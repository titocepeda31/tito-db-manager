<?php
declare(strict_types=1);
// Copy OUTSIDE public_html and Git, with mode0600. Read secrets from the host's private config.
return [
    'environment'=>'production',
    'require_totp'=>true,
    'isolated_environment'=>false,
    'public_root' => '/home/ACCOUNT/public_html',
    'state_dir' => '/home/ACCOUNT/private/db-manager/state',
    'backup_dir' => '/home/ACCOUNT/private/db-manager/backups',
    'dump_binary' => '/usr/bin/mysqldump',
    'installation_id' => 'REPLACE_WITH_PRIVATE_STABLE_INSTALLATION_ID',
    'key_base64' => getenv('DB_MANAGER_KEY') ?: '', // Unique32byte secret, base64. Never send to browser.
    'db' => [
        'host'=>'localhost', 'dbname'=>'REPLACE_WITH_DATABASE',
        'user'=>getenv('DB_MANAGER_USER'), 'password'=>getenv('DB_MANAGER_PASSWORD'),
    ],
    'technical_principals' => [], // Required: see docs/technical-auth.md; no POS users.
    'maintenance' => static function (bool $enable): bool {
        // Must pause ALL host writes/other workers, verify the state, and resume only on success.
        // A private file is insufficient unless every writer actually checks it.
        return false; // Closed until implemented by the host.
    },
];
