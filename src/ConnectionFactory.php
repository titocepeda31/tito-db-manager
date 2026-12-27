<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use PDO;

final class ConnectionFactory
{
    /** Private server configuration only. Never construct from an HTTP body. */
    public static function mysql(array $parameters): Connection
    {
        $parameters['driver'] = 'pdo_mysql';
        $parameters['charset'] = 'utf8mb4';
        $options = $parameters['driverOptions'] ?? [];
        $options[PDO::MYSQL_ATTR_MULTI_STATEMENTS] = false;
        $options[PDO::MYSQL_ATTR_LOCAL_INFILE] = false;
        $options[PDO::ATTR_PERSISTENT] = false;
        $options[PDO::ATTR_EMULATE_PREPARES] = false;
        $parameters['driverOptions'] = $options;
        $connection = DriverManager::getConnection($parameters);
        // Match the MySQL lexer: backslash escapes enabled and no ANSI double-quote identifiers.
        $connection->executeStatement("SET SESSION sql_mode='STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");
        return $connection;
    }
}
