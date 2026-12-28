<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

/** Cron/File Manager setup. Never registered as HTTP. Secrets are written only to private files. */
final class HostingEnrollment
{
    private string $directory;
    public function __construct(private State $store,private SecondFactor $factor,private array $owners,string $stateDirectory)
    {
        if(PHP_SAPI!=='cli')throw new Problem('local_provisioning_required',403);
        $this->directory=$stateDirectory.'/setup';
        if(is_link($this->directory)||(!is_dir($this->directory)&&!mkdir($this->directory,0700)))throw new Problem('private_setup_directory_required');
        chmod($this->directory,0700);
    }
    public function filenames(string $actor):array
    {
        if(!in_array($actor,$this->owners,true))throw new Problem('system_owner_required',403);
        $id=substr(hash('sha256',$actor),0,24);
        return ['enrollment_file'=>'enrollment-'.$id.'.json','confirmation_file'=>'confirmation-'.$id.'.json'];
    }
    private function enabled(string $actor):?bool
    {
        $s=$this->store->db->prepare('SELECT enabled FROM factors WHERE actor=?');$s->execute([$actor]);$v=$s->fetchColumn();
        return $v===false?null:(bool)$v;
    }
    private function path(string $name):string
    {
        $path=$this->directory.'/'.$name;if(is_link($path))throw new Problem('private_setup_file_required');return $path;
    }
    public function provision(string $actor):array
    {
        $names=$this->filenames($actor);$path=$this->path($names['enrollment_file']);$enabled=$this->enabled($actor);
        if($enabled===true){if(is_file($path))unlink($path);return ['state'=>'already_enabled']+$names;}
        if(is_file($path)){
            if(filemtime($path)<time()-900){unlink($path);return ['state'=>'expired_revoke_and_provision_again']+$names;}
            return ['state'=>'enrollment_ready']+$names;
        }
        if($enabled===false)return ['state'=>'pending_revoke_to_create_new_enrollment']+$names;
        $uri=$this->factor->provision($actor);parse_str((string)parse_url($uri,PHP_URL_QUERY),$parameters);
        $old=umask(0077);
        try{
            $handle=fopen($path,'x');if(!$handle)throw new Problem('private_setup_file_required');
            try{
                chmod($path,0600);
                $data=json_encode(['actor'=>$actor,'uri'=>$uri,'manual_secret'=>$parameters['secret'],'expires_at'=>time()+900]+$names,JSON_THROW_ON_ERROR);
                if(fwrite($handle,$data)!==strlen($data))throw new Problem('setup_write_failed');fflush($handle);
            }finally{fclose($handle);}
        }finally{umask($old);}
        return ['state'=>'enrollment_ready']+$names;
    }
    public function enable(string $actor):array
    {
        $names=$this->filenames($actor);$enrollment=$this->path($names['enrollment_file']);$input=$this->path($names['confirmation_file']);
        if(is_file($enrollment)&&filemtime($enrollment)<time()-900)unlink($enrollment);
        if($this->enabled($actor)===true){foreach([$enrollment,$input] as $f)if(is_file($f))unlink($f);return ['state'=>'already_enabled'];}
        if(!is_file($input))return ['state'=>'awaiting_private_confirmation']+$names;
        chmod($input,0600);$mtime=filemtime($input);$raw=file_get_contents($input,false,null,0,1025);unlink($input);
        if($mtime<time()-90||$mtime>time()+5||$raw===false||strlen($raw)>1024)throw new Problem('fresh_private_confirmation_required');
        try{$body=json_decode($raw,true,4,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new Problem('private_confirmation_invalid');}
        if(!is_array($body)||array_keys($body)!==['code']||!is_string($body['code'])||!preg_match('/^[0-9]{6}$/D',$body['code']))throw new Problem('private_confirmation_invalid');
        $this->factor->enable($actor,$body['code']);if(is_file($enrollment))unlink($enrollment);
        return ['state'=>'factor_enabled'];
    }
    public function revoke(string $actor):array
    {
        $names=$this->filenames($actor);
        $this->store->atomic(function()use($actor):void{$this->store->db->prepare('DELETE FROM factors WHERE actor=?')->execute([$actor]);$this->store->event($actor,'factor_revoked_locally');});
        foreach($names as $name){$path=$this->path($name);if(is_file($path))unlink($path);}
        return ['state'=>'factor_revoked'];
    }
}
