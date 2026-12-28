<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use PDO;
use Throwable;

/** A single private control store per target database; never under DOCUMENT_ROOT. */
final class State
{
    public readonly PDO $db;

    public function __construct(string $directory)
    {
        if (!str_starts_with($directory, '/') || is_link($directory)) {
            throw new Problem('private_directory_required', 503);
        }
        if (!is_dir($directory) && !mkdir($directory, 0700, true)) {
            throw new Problem('private_directory_unavailable', 503);
        }
        $real = realpath($directory);
        $root = realpath($_SERVER['DOCUMENT_ROOT'] ?? '/nonexistent');
        if ($real === false || ($root !== false && ($real === $root || str_starts_with($real, $root . '/')))) {
            throw new Problem('state_must_be_outside_public_root', 503);
        }
        chmod($real, 0700);
        $file = $real . '/control.sqlite';
        if (is_link($file)) {
            throw new Problem('private_store_unavailable', 503);
        }
        $this->db = new PDO('sqlite:' . $file, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        chmod($file, 0600);
        $this->db->exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON');
        $this->db->exec("CREATE TABLE IF NOT EXISTS factors (
            actor TEXT PRIMARY KEY, box TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
            last_step INTEGER NOT NULL DEFAULT -1, failures INTEGER NOT NULL DEFAULT 0,
            failure_since INTEGER NOT NULL DEFAULT 0)");
        $this->db->exec("CREATE TABLE IF NOT EXISTS migrations (
            id TEXT PRIMARY KEY, target TEXT NOT NULL, filename TEXT NOT NULL, sha256 TEXT NOT NULL,
            sql TEXT NOT NULL, schema_hash TEXT NOT NULL, statements INTEGER NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending', uploader TEXT NOT NULL, approver TEXT, factor_version TEXT,
            created_at INTEGER NOT NULL, approved_at INTEGER, completed_at INTEGER,
            last_step INTEGER NOT NULL DEFAULT 0, backup TEXT, error TEXT,
            UNIQUE(target,sha256), UNIQUE(target,filename))");
        $this->db->exec('CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
            actor TEXT NOT NULL, event TEXT NOT NULL, migration TEXT)');
        $this->db->exec('CREATE TABLE IF NOT EXISTS setup_sessions (
            grant_id TEXT PRIMARY KEY, actor TEXT NOT NULL, session_hash TEXT NOT NULL,
            csrf_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, operation TEXT NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0, pending_box TEXT, pending_expires_at INTEGER,
            started INTEGER NOT NULL DEFAULT 0)');
        $this->db->exec('CREATE TABLE IF NOT EXISTS setup_attempts (bucket TEXT PRIMARY KEY, failures INTEGER NOT NULL, since INTEGER NOT NULL)');
        $this->db->exec('CREATE TABLE IF NOT EXISTS runtime_checks (name TEXT PRIMARY KEY, at INTEGER NOT NULL, detail TEXT NOT NULL)');
        $this->atomic(function():void{
            $columns=$this->db->query('PRAGMA table_info(migrations)')->fetchAll(PDO::FETCH_ASSOC);
            if(!in_array('approval_policy',array_column($columns,'name'),true))$this->db->exec('ALTER TABLE migrations ADD COLUMN approval_policy TEXT');
        }); // Upgrade of PRIVATE SQLite only, not a business-DB migration.
    }

    public function atomic(callable $work): mixed
    {
        $this->db->exec('BEGIN IMMEDIATE');
        try {
            $result = $work($this->db);
            $this->db->exec('COMMIT');
            return $result;
        } catch (Throwable $e) {
            $this->db->exec('ROLLBACK');
            throw $e;
        }
    }

    public function event(string $actor, string $event, ?string $migration = null): void
    {
        $this->db->prepare('INSERT INTO audit(at,actor,event,migration) VALUES(?,?,?,?)')
            ->execute([time(), $actor, $event, $migration]);
    }

    public function migration(string $id): array
    {
        $s = $this->db->prepare('SELECT * FROM migrations WHERE id=?');
        $s->execute([$id]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: throw new Problem('migration_not_found', 404);
    }
}
