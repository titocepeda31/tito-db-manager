<?php
declare(strict_types=1);
// Recipe for the existing Slim API. Keep the actual credentials/config outside the repository.
// Host must load its bootstrap/authUser/accessIdentity/accessEnforce and Composer first.
use TitoLabs\DbManager\{MaintenanceGate,Runtime};

// 1. Build this gate once per process in the host's PRIVATE config factory (HTTP AND all workers).
// $gate = new MaintenanceGate($privateStateDirectory, '/tito-trazabilidad-api/ops/db');
// Add the same callable to the private DB Manager config:
// 'maintenance' => $gate->set(...)
// Existing cron/background writers must use $gate->withShared(fn()=>existingWork()).

// 2. Private authentication callback for Tito Trazabilidad, not caller-supplied actor IDs:
$authenticateTito = static function (\Psr\Http\Message\ServerRequestInterface $request): ?string {
    try {
        $db = db();
        $user = accessIdentity($db, authUser($request, $db));
        accessEnforce($request, $user);
        if (($user['role'] ?? null) !== 'admin' || !empty($user['custom_role'])) {
            return null;
        }
        return 'tito:' . (int) $user['business_id'] . ':' . (int) $user['id'];
    } catch (Throwable) {
        return null;
    }
};
// Put that callback in the private config's 'authenticate'. Configure EXACT actor(s) in
// 'allowed_actors' independently; being a tenant admin alone does not grant global authority.
$canExecuteTito = static function (string $actor): bool {
    if (!preg_match('/^tito:([1-9][0-9]*):([1-9][0-9]*)$/D',$actor,$ids)) { return false; }
    $db=db();
    $s=$db->prepare('SELECT u.id,u.business_id,u.email,u.role,b.name AS business_name FROM users u JOIN businesses b ON b.id=u.business_id LEFT JOIN business_access_state bas ON bas.business_id=b.id WHERE u.business_id=? AND u.id=? AND u.is_active=1 AND COALESCE(bas.is_active,1)=1');
    $s->execute([(int)$ids[1],(int)$ids[2]]);$row=$s->fetch();$s->closeCursor();
    if(!$row) { return false; }
    $user=accessIdentity($db,$row);
    return ($user['role']??null)==='admin' && empty($user['custom_role']);
};
// Put that callback in 'can_execute'. It does not grant authority by itself: Runtime also
// rechecks allowed_actors, and Manager checks that the same second factor remains enabled.

// 3. In index.php after $app exists, opt-in ONLY after all writers cooperate with the gate:
// if (getenv('TITO_DB_MANAGER_ENABLED') === '1') {
//     $runtime = Runtime::load();
//     $runtime->api()->register($app, '/ops/db');
//     $app->add($gate->middleware(...));
// }
// Slim middleware runs last-added-first: place the gate inside host error/CORS handlers,
// but outside handlers that can write to the DB. Trust proxy HTTPS only through host settings.

// 4. In the restricted owner screen, load web/db-manager.css and mount the reusable panel:
// import { mountDbManager } from 'titolabs-db-manager/web/db-manager.js';
// const unmount = mountDbManager(element, {request:(path, options)=>api(path,options)});
// Pass the host's real API helper (returns decoded JSON and throws on non-2xx). No session
// token is stored by this package. Hide the menu for everyone outside the server owner list.
