<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Doctrine\DBAL\Connection;

final class MysqlTarget implements Target
{
    private readonly string $database;

    public function __construct(private Connection $connection, private string $installationId)
    {
        $this->database = (string) $connection->fetchOne('SELECT DATABASE()');
        if (!preg_match('/^[a-zA-Z0-9_$\-]{1,64}$/D', $this->database) || strlen($installationId) < 16) {
            throw new Problem('configured_database_required', 503);
        }
    }

    public function identity(): string
    {
        return hash('sha256', $this->installationId . '\0' . $this->database);
    }

    public function overview(): array
    {
        $this->connection->fetchOne('SELECT 1');
        return ['available' => true, 'target' => $this->identity(), 'schema_sha256' => $this->schemaHash()];
    }

    public function schemaHash(): string
    {
        $parts = [];
        // Defaults are used internally to detect drift, never exported by metadata endpoints.
        foreach ([
            'SELECT TABLE_NAME,TABLE_TYPE,ENGINE,TABLE_COLLATION FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME',
            'SELECT TABLE_NAME,COLUMN_NAME,ORDINAL_POSITION,COLUMN_TYPE,IS_NULLABLE,COLUMN_DEFAULT,EXTRA,COLLATION_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,ORDINAL_POSITION',
            'SELECT TABLE_NAME,INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,SUB_PART FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,BINARY INDEX_NAME,SEQ_IN_INDEX',
            'SELECT TABLE_NAME,CONSTRAINT_NAME,COLUMN_NAME,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME,ORDINAL_POSITION FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,BINARY CONSTRAINT_NAME,ORDINAL_POSITION',
        ] as $query) {
            $rows = $this->connection->fetchAllAssociative($query . ' LIMIT 10001');
            if (count($rows) > 10000) {
                throw new Problem('metadata_limit_exceeded', 503);
            }
            $parts[] = $rows;
        }
        return hash('sha256', json_encode($parts, JSON_THROW_ON_ERROR));
    }

    public function tables(string $after): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT TABLE_NAME AS name,TABLE_TYPE AS kind,ENGINE AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND BINARY TABLE_NAME>BINARY ? ORDER BY BINARY TABLE_NAME LIMIT 101', [$after]);
        $more = count($rows) > 100;
        $rows = array_slice($rows, 0, 100);
        return ['tables' => $rows, 'next_after' => $more ? end($rows)['name'] : null];
    }

    public function table(string $name): array
    {
        if (strlen($name) < 1 || strlen($name) > 64) {
            throw new Problem('invalid_table');
        }
        $rows = $this->connection->fetchAllAssociative(
            'SELECT COLUMN_NAME AS name,COLUMN_TYPE AS type,IS_NULLABLE AS nullable,EXTRA AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND BINARY TABLE_NAME=BINARY ? ORDER BY ORDINAL_POSITION LIMIT 1001', [$name]);
        if (!$rows) {
            throw new Problem('table_not_found', 404);
        }
        if (count($rows) > 1000) {
            throw new Problem('metadata_limit_exceeded', 503);
        }
        $indexes = $this->connection->fetchAllAssociative(
            'SELECT INDEX_NAME AS name,NON_UNIQUE AS non_unique,COLUMN_NAME AS column_name,SEQ_IN_INDEX AS position FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND BINARY TABLE_NAME=BINARY ? ORDER BY INDEX_NAME,SEQ_IN_INDEX LIMIT 1001', [$name]);
        $relations = $this->connection->fetchAllAssociative(
            'SELECT CONSTRAINT_NAME AS name,COLUMN_NAME AS column_name,REFERENCED_TABLE_NAME AS referenced_table,REFERENCED_COLUMN_NAME AS referenced_column FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND BINARY TABLE_NAME=BINARY ? AND REFERENCED_TABLE_NAME IS NOT NULL ORDER BY CONSTRAINT_NAME,ORDINAL_POSITION LIMIT 1001', [$name]);
        if (count($indexes) > 1000 || count($relations) > 1000) {
            throw new Problem('metadata_limit_exceeded', 503);
        }
        return ['name' => $name, 'columns' => $rows, 'indexes' => $indexes, 'foreign_keys' => $relations];
    }

    /** Require a dedicated account with grants confined to this database. Roles fail closed. */
    private function checkGrants(): void
    {
        foreach ($this->connection->fetchFirstColumn('SHOW GRANTS FOR CURRENT_USER') as $grant) {
            if (!preg_match('/^GRANT (.+) ON (.+) TO /i', $grant, $match)
                || str_contains(strtoupper($grant), 'WITH GRANT OPTION')) {
                throw new Problem('database_scoped_account_required', 503);
            }
            $scope = str_replace('``', '`', $match[2]);
            if ($scope === '*.*' && strtoupper($match[1]) === 'USAGE') {
                continue;
            }
            // In database-level grants '_' is a wildcard unless escaped; cPanel names contain it.
            $exactDatabase = str_replace('_', '\\_', $this->database);
            if ($scope !== '`' . $exactDatabase . '`.*') {
                throw new Problem('database_scoped_account_required', 503);
            }
        }
    }

    public function exclusive(callable $work): mixed
    {
        $this->checkGrants();
        $lock = 'tito-db-' . substr(hash('sha256', $this->database), 0, 40);
        if ((int) $this->connection->fetchOne('SELECT GET_LOCK(?,0)', [$lock]) !== 1) {
            throw new Problem('database_busy', 409);
        }
        try {
            $this->connection->executeStatement('SET SESSION lock_wait_timeout=5');
            $this->connection->executeStatement('SET SESSION innodb_lock_wait_timeout=5');
            return $work();
        } finally {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(?)', [$lock]);
        }
    }

    public function execute(string $sql): void
    {
        $this->connection->executeStatement($sql);
    }
}
