<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

final class SetupGrant
{
    public static function load(string $path,string $publicRoot):array
    {
        $real=realpath($path);$root=realpath($publicRoot);
        if(!$root||!str_starts_with($path,'/')||is_link($path)||!$real||!is_file($real)
            ||$real===$root||str_starts_with($real,$root.'/')||(fileperms($real)&0077)!==0||filesize($real)>2048)throw new Problem('private_setup_grant_required',403);
        try{$g=json_decode((string)file_get_contents($real),true,8,JSON_THROW_ON_ERROR);}catch(\Throwable){throw new Problem('invalid_setup_grant',403);}
        return self::validate($g);
    }
    public static function validate(mixed $g):array
    {
        if(!is_array($g)||array_diff(array_keys($g),['id','actor','operation','token_sha256','issued_at','expires_at'])
            ||!is_string($g['id']??null)||!preg_match('/^[a-f0-9]{32}$/D',$g['id'])
            ||!is_string($g['actor']??null)||!preg_match('/^tech:[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/D',$g['actor'])
            ||!in_array($g['operation']??null,['enroll','rotate'],true)
            ||!is_string($g['token_sha256']??null)||!preg_match('/^[a-f0-9]{64}$/D',$g['token_sha256'])
            ||!is_int($g['issued_at']??null)||!is_int($g['expires_at']??null)
            ||$g['issued_at']>time()+30||$g['expires_at']<=$g['issued_at']||$g['expires_at']-$g['issued_at']>900
            ||$g['expires_at']<=time())throw new Problem('invalid_or_expired_setup_grant',403);
        return $g;
    }
}
