<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

/** Read only from private host configuration. No HTTP field changes policy. */
final readonly class ApprovalPolicy
{
    public function __construct(public string $environment,public bool $requireTotp=true,public bool $isolated=false)
    {
        if(!in_array($environment,['development','staging','production'],true))throw new Problem('explicit_known_environment_required',503);
        if(!$requireTotp&&($environment==='production'||!$isolated))throw new Problem('totp_required_outside_isolated_nonproduction',503);
    }
    public static function fromConfig(array $config):self
    {
        $env=$config['environment']??null;
        $required=array_key_exists('require_totp',$config)?$config['require_totp']:true;
        $isolated=array_key_exists('isolated_environment',$config)?$config['isolated_environment']:false;
        if(!is_string($env)||!is_bool($required)||!is_bool($isolated))throw new Problem('strict_approval_policy_required',503);
        return new self($env,$required,$isolated);
    }
    public function description():array{return ['environment'=>$this->environment,'require_totp'=>$this->requireTotp];}
    public function fingerprint():string{return hash('sha256',json_encode([$this->environment,$this->requireTotp,$this->isolated],JSON_THROW_ON_ERROR));}
}
