<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Psr\Http\Message\ServerRequestInterface;

/** Private technical identities, independent of business users and sessions. */
final class TechnicalAccess
{
    public function __construct(private array $principals, private ?ApprovalPolicy $policy=null)
    {
        if (!$principals || array_is_list($principals)) throw new Problem('technical_principals_required',503);
        $hashes=[];
        foreach ($principals as $actor=>$record) {
            if (!is_string($actor) || !preg_match('/^tech:[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/D',$actor)
                || !is_array($record) || array_diff(array_keys($record),['token_sha256','expires_at','active','scope'])
                || !is_string($record['token_sha256']??null) || !preg_match('/^[a-f0-9]{64}$/D',$record['token_sha256'])
                || !is_int($record['expires_at']??null) || $record['expires_at']<=0
                || (array_key_exists('scope',$record) && !in_array($record['scope'],['operator','schema_read','migration_prepare','migration_dev'],true))
                || !is_bool($record['active']??null) || isset($hashes[$record['token_sha256']])) {
                throw new Problem('invalid_technical_principal',503);
            }
            $hashes[$record['token_sha256']]=true;
        }
    }

    public function actors():array { return array_keys($this->principals); }

    public function operatorActors():array
    {
        return array_values(array_filter($this->actors(),$this->canExecute(...)));
    }

    public function canExecute(string $actor):bool
    {
        return $this->isActive($actor) && ($this->principals[$actor]['scope']??'operator')==='operator';
    }

    /** Delegation is valid only for an explicitly isolated development installation. */
    private function developmentAllowed():bool
    {
        return $this->policy!==null && $this->policy->environment==='development'
            && $this->policy->isolated && !$this->policy->requireTotp;
    }

    public function canApproveDevelopment(string $actor):bool
    {
        return $this->isActive($actor) && ($this->principals[$actor]['scope']??'')==='migration_dev'
            && $this->developmentAllowed();
    }

    /** Worker authorization only, not human operator or factor setup authorization. */
    public function canExecuteMigration(string $actor):bool
    {
        return $this->canExecute($actor) || $this->canApproveDevelopment($actor);
    }

    public function allowsRequest(string $actor,string $method,string $tail):bool
    {
        if (!$this->isActive($actor)) return false;
        if ($this->canExecute($actor)) return true;
        if ($method==='GET' && ($tail==='database' || $tail==='tables'
            || preg_match('/^tables\/[a-zA-Z0-9_]{1,64}$/D',$tail)===1)) return true;
        if ($this->canApproveDevelopment($actor) && $method==='POST'
            && preg_match('/^migrations\/[a-f0-9]{32}\/approve-development$/D',$tail)===1) return true;
        if (!in_array($this->principals[$actor]['scope']??'',['migration_prepare','migration_dev'],true)) return false;
        return ($method==='POST' && $tail==='migrations')
            || ($method==='GET' && preg_match('/^migrations\/[a-f0-9]{32}$/D',$tail)===1)
            || ($method==='POST' && preg_match('/^migrations\/[a-f0-9]{32}\/review$/D',$tail)===1);
    }

    private function isActive(string $actor):bool
    {
        $record=$this->principals[$actor]??null;
        return $record!==null && $record['active']===true && $record['expires_at']>time()
            && (($record['scope']??'')!=='migration_dev' || $this->developmentAllowed());
    }

    public function authenticate(ServerRequestInterface $request):?string
    {
        if ($request->getUri()->getScheme()!=='https'
            || !preg_match('/^Bearer (dbm_[a-f0-9]{64})$/D',$request->getHeaderLine('Authorization'),$m)) return null;
        $digest=hash('sha256',$m[1]);
        foreach ($this->principals as $actor=>$record) {
            if (hash_equals($record['token_sha256'],$digest) && $this->isActive($actor)) return $actor;
        }
        return null;
    }
}
