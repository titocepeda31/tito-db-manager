<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Psr\Http\Message\ServerRequestInterface;

/** Private technical identities, independent of business users and sessions. */
final class TechnicalAccess
{
    public function __construct(private array $principals)
    {
        if (!$principals || array_is_list($principals)) throw new Problem('technical_principals_required',503);
        $hashes=[];
        foreach ($principals as $actor=>$record) {
            if (!is_string($actor) || !preg_match('/^tech:[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/D',$actor)
                || !is_array($record) || array_diff(array_keys($record),['token_sha256','expires_at','active'])
                || !is_string($record['token_sha256']??null) || !preg_match('/^[a-f0-9]{64}$/D',$record['token_sha256'])
                || !is_int($record['expires_at']??null) || $record['expires_at']<=0
                || !is_bool($record['active']??null) || isset($hashes[$record['token_sha256']])) {
                throw new Problem('invalid_technical_principal',503);
            }
            $hashes[$record['token_sha256']]=true;
        }
    }

    public function actors():array { return array_keys($this->principals); }

    public function canExecute(string $actor):bool
    {
        $record=$this->principals[$actor]??null;
        return $record!==null && $record['active']===true && $record['expires_at']>time();
    }

    public function authenticate(ServerRequestInterface $request):?string
    {
        if ($request->getUri()->getScheme()!=='https'
            || !preg_match('/^Bearer (dbm_[a-f0-9]{64})$/D',$request->getHeaderLine('Authorization'),$m)) return null;
        $digest=hash('sha256',$m[1]);
        foreach ($this->principals as $actor=>$record) {
            if (hash_equals($record['token_sha256'],$digest) && $this->canExecute($actor)) return $actor;
        }
        return null;
    }
}
