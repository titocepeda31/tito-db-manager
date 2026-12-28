<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use OTPHP\TOTP;
use PDO;

final class SecondFactor
{
    public function __construct(private State $state, private string $key)
    {
        if (strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new Problem('private_32_byte_key_required', 503);
        }
    }

    /** Internal wizard primitive: never register directly as an anonymous endpoint. */
    public function candidate(string $actor):array
    {
        $secret=\ParagonIE\ConstantTime\Base32::encodeUpper(random_bytes(20));
        $otp=TOTP::create($secret);$otp->setLabel(str_replace(':','-',$actor));$otp->setIssuer('Tito DB Manager');
        $nonce=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return ['box'=>base64_encode($nonce.sodium_crypto_secretbox($secret,$nonce,$this->key)),
            'uri'=>$otp->getProvisioningUri(),'manual_secret'=>$secret];
    }

    public function candidateMatches(string $box,string $code):bool
    {
        $raw=base64_decode($box,true);
        $secret=is_string($raw)&&strlen($raw)>40?sodium_crypto_secretbox_open(substr($raw,24),substr($raw,0,24),$this->key):false;
        return is_string($secret)&&preg_match('/^[0-9]{6}$/D',$code)===1&&TOTP::create($secret)->verify($code,time(),0);
    }

    /** Caller holds the private store transaction and has verified the candidate. */
    public function installCandidate(string $actor,string $box):void
    {
        $this->state->db->prepare('INSERT INTO factors(actor,box,enabled,last_step) VALUES(?,?,1,?) ON CONFLICT(actor) DO UPDATE SET box=excluded.box,enabled=1,last_step=excluded.last_step,failures=0,failure_since=0')
            ->execute([$actor,$box,intdiv(time(),30)]);
        $this->state->event($actor,'factor_enabled_by_setup');
    }

    /** Local CLI only. Re-enrolment requires an explicit local revoke first. */
    public function provision(string $actor): string
    {
        if (PHP_SAPI !== 'cli' || !preg_match('/^[a-zA-Z0-9:_@.\-]{1,100}$/D', $actor)) {
            throw new Problem('local_provisioning_required', 403);
        }
        $otp = TOTP::create();
        $otp->setLabel(str_replace(':', '-', $actor));
        $otp->setIssuer('Tito DB Manager');
        $uri = $otp->getProvisioningUri();
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $box = base64_encode($nonce . sodium_crypto_secretbox($otp->getSecret(), $nonce, $this->key));
        try {
            $this->state->db->prepare('INSERT INTO factors(actor,box) VALUES(?,?)')->execute([$actor, $box]);
        } catch (\PDOException) {
            throw new Problem('factor_already_provisioned', 409);
        }
        $this->state->event($actor, 'factor_provisioned');
        return $uri;
    }

    public function enable(string $actor, string $code): void
    {
        if (PHP_SAPI !== 'cli') {
            throw new Problem('local_provisioning_required', 403);
        }
        $ok = $this->state->atomic(function () use ($actor, $code): bool {
            if (!$this->consume($actor, $code, time(), true)) {
                return false;
            }
            $this->state->db->prepare('UPDATE factors SET enabled=1 WHERE actor=?')->execute([$actor]);
            $this->state->event($actor, 'factor_enabled');
            return true;
        });
        if (!$ok) {
            throw new Problem('invalid_factor', 403);
        }
    }

    /** Caller holds BEGIN IMMEDIATE and must commit failures as well as successes. */
    public function consume(string $actor, string $code, int $now, bool $enrolling = false): bool
    {
        $s = $this->state->db->prepare('SELECT * FROM factors WHERE actor=?');
        $s->execute([$actor]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        if (!$r || (!$enrolling && !(bool) $r['enabled'])) {
            return false;
        }
        $since = (int) $r['failure_since'];
        $fails = $since > $now - 300 ? (int) $r['failures'] : 0;
        if ($fails >= 5) {
            return false;
        }
        $raw = base64_decode($r['box'], true);
        $secret = is_string($raw) && strlen($raw) > 40
            ? sodium_crypto_secretbox_open(substr($raw, 24), substr($raw, 0, 24), $this->key) : false;
        $step = intdiv($now, 30);
        $valid = is_string($secret) && preg_match('/^[0-9]{6}$/D', $code)
            && $step > (int) $r['last_step'] && TOTP::create($secret)->verify($code, $now, 0);
        $this->state->db->prepare('UPDATE factors SET last_step=?,failures=?,failure_since=? WHERE actor=?')
            ->execute([$valid ? $step : $r['last_step'], $valid ? 0 : $fails + 1,
                $valid ? 0 : ($fails === 0 ? $now : $since), $actor]);
        return (bool) $valid;
    }
}
