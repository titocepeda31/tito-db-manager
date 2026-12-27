<?php
// In the existing private API bootstrap, after Composer and verified proxy/HTTPS middleware:
// $app is the existing Slim\App, do not create a second public application.
use TitoLabs\DbManager\Runtime;

if (getenv('TITO_DB_MANAGER_ENABLED') === '1') {
    $dbManager = Runtime::load();
    $dbManager->api()->register($app, '/ops/db');
}
// Keep disabled until authentication, owner allowlist, TOTP, maintenance, backup/restore QA
// and private CLI worker are configured. No DB connection credentials are accepted over HTTP.
