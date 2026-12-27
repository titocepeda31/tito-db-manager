<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Doctrine\DBAL\Connection;

/** Local cPanel/MySQL only. Remote/TLS and non-InnoDB hosts must supply their own Backup. */
final class MySqlDumpBackup implements Backup
{
    public function __construct(
        private Connection $connection,
        private string $target,
        private string $executable,
        private string $directory,
        private array $credentials,
    ) {}

    public function create(string $target, string $migration): string
    {
        if (!hash_equals($this->target, $target) || !is_executable($this->executable)
            || !str_starts_with($this->executable, '/') || !preg_match('/^[a-f0-9]{32}$/D', $migration)) {
            throw new Problem('backup_not_configured');
        }
        if (!in_array($this->credentials['host'] ?? 'localhost', ['localhost', '127.0.0.1'], true)
            || ($this->credentials['dbname'] ?? '') !== $this->connection->fetchOne('SELECT DATABASE()')) {
            throw new Problem('local_backup_target_required');
        }
        if ((int) $this->connection->fetchOne("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND ENGINE<>'InnoDB'") !== 0) {
            throw new Problem('non_transactional_tables_require_backup_adapter');
        }
        if (is_link($this->directory) || !str_starts_with($this->directory, '/')) {
            throw new Problem('private_backup_directory_required');
        }
        if (!is_dir($this->directory) && !mkdir($this->directory, 0700, true)) {
            throw new Problem('backup_directory_unavailable');
        }
        $root = realpath($_SERVER['DOCUMENT_ROOT'] ?? '/nonexistent');
        $real = realpath($this->directory);
        if (!$real || ($root && ($real === $root || str_starts_with($real, $root . '/')))) {
            throw new Problem('backup_must_be_outside_public_root');
        }
        chmod($real, 0700);
        $base = $real . '/' . $migration . '-' . bin2hex(random_bytes(8));
        $options = $base . '.cnf';
        $output = $base . '.sql';
        $error = $base . '.stderr';
        $text = "[client]\n";
        foreach (['host'=>'host','port'=>'port','user'=>'user','password'=>'password','unix_socket'=>'socket'] as $key => $option) {
            if (!isset($this->credentials[$key])) {
                continue;
            }
            $value = (string) $this->credentials[$key];
            if (preg_match('/[\x00-\x1f\x7f]/', $value)) {
                throw new Problem('unsupported_backup_configuration');
            }
            $text .= $option . '="' . str_replace(['\\','"'], ['\\\\','\\"'], $value) . "\"\n";
        }
        $old = umask(0077);
        try {
            if (file_put_contents($options, $text, LOCK_EX) === false) {
                throw new Problem('backup_configuration_unavailable');
            }
            $db = $this->credentials['dbname'];
            if (!preg_match('/^[a-zA-Z0-9_$\-]{1,64}$/D', $db) || str_starts_with($db, '-')) {
                throw new Problem('unsupported_database_name');
            }
            $process = proc_open([
                $this->executable, '--defaults-extra-file=' . $options, '--single-transaction', '--quick',
                '--hex-blob', '--skip-comments', '--no-tablespaces', '--triggers', $db,
            ], [0 => ['pipe','r'], 1 => ['file',$output,'x'], 2 => ['file',$error,'x']], $pipes);
            if (!is_resource($process)) {
                throw new Problem('backup_process_unavailable');
            }
            fclose($pipes[0]);
            $started = time();
            do {
                $status = proc_get_status($process);
                if (!$status['running']) {
                    break;
                }
                if (time() - $started > 120) {
                    proc_terminate($process, 9);
                    proc_close($process);
                    throw new Problem('backup_timed_out');
                }
                usleep(100000);
            } while (true);
            $code = $status['exitcode'];
            proc_close($process);
            clearstatcache(true, $output);
            if ($code !== 0 || !is_file($output) || filesize($output) < 100) {
                throw new Problem('backup_failed');
            }
            // Completion/hash attest file creation, not a restore drill. Keep the artifact private.
            $sha = hash_file('sha256', $output);
            $receipt = json_encode(['target'=>$target,'migration'=>$migration,'sha256'=>$sha,'at'=>time()], JSON_THROW_ON_ERROR);
            file_put_contents($base . '.json', $receipt, LOCK_EX);
            return $sha;
        } finally {
            umask($old);
            if (is_file($options)) {
                unlink($options);
            }
            if (is_file($error)) {
                unlink($error);
            }
        }
    }
}
