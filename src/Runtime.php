<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

/** Private bootstrap shared by the HTTP adapter and CLI; no environment from HTTP inputs. */
final class Runtime
{
    public readonly array $config;
    public readonly TechnicalAccess $access;
    public readonly State $state;
    public readonly SecondFactor $factor;
    public readonly MysqlTarget $target;
    public readonly Manager $manager;
    public readonly Backup $backup;

    public function __construct(array $config)
    {
        $policy=ApprovalPolicy::fromConfig($config);
        $this->access=new TechnicalAccess($config['technical_principals']??[],$policy);
        $this->config=['allowed_actors'=>$this->access->operatorActors()]+$config;
        $root = realpath($config['public_root'] ?? '');
        if (!$root) {
            throw new Problem('public_root_required', 503);
        }
        $_SERVER['DOCUMENT_ROOT'] = $root;
        $key = base64_decode($config['key_base64'] ?? '', true);
        if (!is_string($key) || strlen($key) !== 32) {
            throw new Problem('private_32_byte_key_required', 503);
        }
        $this->state = new State($config['state_dir']);
        $this->factor = new SecondFactor($this->state, $key);
        $connection = ConnectionFactory::mysql($config['db']);
        $this->target = new MysqlTarget($connection, $config['installation_id']);
        $this->manager = new Manager($this->state, $this->target, new SqlPlan(), $this->factor,$policy);
        $this->backup = $config['backup'] ?? new MySqlDumpBackup($connection, $this->target->identity(),
            $config['dump_binary'], $config['backup_dir'], $config['db']);
    }

    public static function load(): self
    {
        $path = getenv('TITO_DB_MANAGER_CONFIG');
        return self::fromFile(is_string($path)?$path:'');
    }

    /** Local CLI or trusted host code only; never an HTTP-supplied filename. */
    public static function fromFile(string $path):self
    {
        if (!$path || !str_starts_with($path, '/') || !is_file($path) || is_link($path)) {
            throw new Problem('private_config_required', 503);
        }
        $config = require $path;
        if (!is_array($config)) {
            throw new Problem('invalid_private_config', 503);
        }
        $root = realpath($config['public_root'] ?? '');
        $real = realpath($path);
        if (!$root || !$real || $real === $root || str_starts_with($real, $root . '/')) {
            throw new Problem('config_must_be_outside_public_root', 503);
        }
        return new self($config);
    }

    public function api(): Api
    {
        return new Api($this->manager, $this->target, $this->access->authenticate(...), $this->access->actors(), $this->access->allowsRequest(...), $this->access->canExecute(...), $this->access->canApproveDevelopment(...));
    }

    public function canExecute(string $actor): bool
    {
        return $this->access->canExecuteMigration($actor);
    }
}
