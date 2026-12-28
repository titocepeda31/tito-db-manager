<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

/** Trusted composition only. Grant/actor are never taken from an HTTP role or POS session. */
final class SetupWizard
{
    public function __construct(private State $store,private SecondFactor $factor,private array $grant,private \Closure $diagnostics,private ?\Closure $cleanup=null)
    {
        SetupGrant::validate($grant);
        $store->db->prepare('UPDATE setup_sessions SET pending_box=NULL,completed=1 WHERE expires_at<=?')->execute([time()]);
        $store->db->prepare('UPDATE setup_sessions SET pending_box=NULL WHERE pending_expires_at<=?')->execute([time()]);
    }
    private function failure(string $reason):array {return ['error'=>$reason];}
    private function rate(string $bucket,bool $failed):bool
    {
        $s=$this->store->db->prepare('SELECT failures,since FROM setup_attempts WHERE bucket=?');$s->execute([$bucket]);$r=$s->fetch(\PDO::FETCH_ASSOC);
        $count=$r&&$r['since']>time()-300?(int)$r['failures']:0;
        if($count>=5)return false;
        if($failed)$this->store->db->prepare('INSERT INTO setup_attempts(bucket,failures,since) VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET failures=excluded.failures,since=excluded.since')->execute([$bucket,$count+1,$count?(int)$r['since']:time()]);
        return true;
    }
    public function redeem(string $actor,string $token):array
    {
        return $this->store->atomic(function()use($actor,$token):array{
            $bucket='redeem:'.$this->grant['actor'];
            if(!$this->rate($bucket,false))return $this->failure('setup_rate_limited');
            if($actor!==$this->grant['actor']||!preg_match('/^[a-f0-9]{64}$/D',$token)||!hash_equals($this->grant['token_sha256'],hash('sha256',$token))){$this->rate($bucket,true);return $this->failure('setup_not_authorized');}
            $s=$this->store->db->prepare('SELECT 1 FROM setup_sessions WHERE grant_id=?');$s->execute([$this->grant['id']]);
            if($s->fetchColumn())return $this->failure('setup_grant_already_used');
            $cookie=bin2hex(random_bytes(32));$csrf=bin2hex(random_bytes(32));
            $this->store->db->prepare('INSERT INTO setup_sessions(grant_id,actor,session_hash,csrf_hash,expires_at,operation) VALUES(?,?,?,?,?,?)')
                ->execute([$this->grant['id'],$actor,hash('sha256',$cookie),hash('sha256',$csrf),$this->grant['expires_at'],$this->grant['operation']]);
            $this->store->event($actor,'setup_grant_redeemed');
            return ['state'=>'setup_authorized','csrf'=>$csrf,'expires_at'=>$this->grant['expires_at'],'cookie'=>$cookie];
        });
    }
    public function action(string $actor,string $cookie,string $csrf,string $action,array $body):array
    {
        $result=$this->store->atomic(function()use($actor,$cookie,$csrf,$action,$body):array{
            $s=$this->store->db->prepare('SELECT * FROM setup_sessions WHERE grant_id=?');$s->execute([$this->grant['id']]);$r=$s->fetch(\PDO::FETCH_ASSOC);
            if(!$r||$r['completed']||$r['expires_at']<=time()||$actor!==$r['actor']||$actor!==$this->grant['actor']
                ||!preg_match('/^[a-f0-9]{64}$/D',$cookie)||!hash_equals($r['session_hash'],hash('sha256',$cookie)))return $this->failure('setup_session_unavailable');
            if(!preg_match('/^[a-f0-9]{64}$/D',$csrf)||!hash_equals($r['csrf_hash'],hash('sha256',$csrf)))return $this->failure('setup_csrf_or_replay');
            $next=bin2hex(random_bytes(32));$this->store->db->prepare('UPDATE setup_sessions SET csrf_hash=? WHERE grant_id=?')->execute([hash('sha256',$next),$r['grant_id']]);
            $reply=$this->operate($r,$action,$body);
            return $reply+['csrf'=>$next,'expires_at'=>(int)$r['expires_at']];
        });
        if(($result['state']??'')==='setup_status'){
            try{$result['diagnostics']=($this->diagnostics)();}catch(\Throwable){$result['diagnostics']=['state'=>'diagnostic_unavailable','action'=>'check_private_configuration'];}
        }
        return $result;
    }
    private function operate(array $r,string $action,array $body):array
    {
        if(array_keys($body)!==($action==='confirm'?['code']:[]))return $this->failure('unexpected_setup_fields');
        $s=$this->store->db->prepare('SELECT enabled FROM factors WHERE actor=?');$s->execute([$r['actor']]);$enabled=$s->fetchColumn();
        if($action==='status')return ['state'=>'setup_status','factor_enabled'=>(bool)$enabled,'operation'=>$r['operation']];
        if(in_array($action,['finish','cancel'],true)){
            if($action==='finish'&&(!$enabled||$r['pending_box']!==null||($r['operation']==='rotate'&&(int)$r['started']!==2)))return $this->failure('confirmed_factor_required');
            $this->store->db->prepare('UPDATE setup_sessions SET completed=1,pending_box=NULL WHERE grant_id=?')->execute([$r['grant_id']]);
            $this->store->event($r['actor'],$action==='finish'?'setup_completed':'setup_cancelled');
            return ['state'=>'setup_closed'];
        }
        if($action==='begin'){
            if($r['started'])return $this->failure('enrollment_already_started_reauthorize');
            if($enabled&&$r['operation']!=='rotate')return ['state'=>'factor_already_enabled'];
            // A private rotate grant explicitly authorizes cleanup of exposed old setup files.
            if($this->cleanup!==null)($this->cleanup)($r['actor']);
            $candidate=$this->factor->candidate($r['actor']);$expires=min((int)$r['expires_at'],time()+600);
            $this->store->db->prepare('UPDATE setup_sessions SET started=1,pending_box=?,pending_expires_at=? WHERE grant_id=?')->execute([$candidate['box'],$expires,$r['grant_id']]);
            $this->store->event($r['actor'],'setup_candidate_created');
            return ['state'=>'enrollment_ready','uri'=>$candidate['uri'],'manual_secret'=>$candidate['manual_secret'],'enrollment_expires_at'=>$expires];
        }
        if($action==='confirm'){
            if(!$r['pending_box']||$r['pending_expires_at']<=time()){
                $this->store->db->prepare('UPDATE setup_sessions SET pending_box=NULL WHERE grant_id=?')->execute([$r['grant_id']]);
                return $this->failure('enrollment_expired_reauthorize');
            }
            $bucket='totp:'.$r['actor'];
            if(!$this->rate($bucket,false))return $this->failure('setup_rate_limited');
            if(!is_string($body['code'])||!$this->factor->candidateMatches($r['pending_box'],$body['code'])){
                $this->rate($bucket,true);$this->store->event($r['actor'],'setup_factor_rejected');return $this->failure('invalid_factor');
            }
            $this->factor->installCandidate($r['actor'],$r['pending_box']);
            $this->store->db->prepare('UPDATE setup_sessions SET pending_box=NULL,pending_expires_at=NULL,started=2 WHERE grant_id=?')->execute([$r['grant_id']]);
            return ['state'=>'factor_enabled'];
        }
        return $this->failure('setup_action_not_found');
    }
}
