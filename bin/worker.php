<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
define('TITO_DB_MANAGER_WORKER', true); // Private host callbacks may read auth state during maintenance.
require dirname(__DIR__) . '/vendor/autoload.php';

use TitoLabs\DbManager\{Problem,Runtime};

try {
    $runtime = Runtime::load();
    \TitoLabs\DbManager\SetupDiagnostics::cliReceipt($runtime);
    $lockPath=$runtime->config['state_dir'].'/worker.lock';
    if(is_link($lockPath)) { throw new Problem('private_lock_required'); }
    $lock=fopen($lockPath,'c+');
    if(!$lock || !flock($lock,LOCK_EX|LOCK_NB)) { echo "worker_busy\n"; exit(0); }
    chmod($lockPath,0600);
    $s=$runtime->state->db->prepare("SELECT COUNT(*) FROM migrations WHERE target=? AND state IN ('queued','running')");
    $s->execute([$runtime->target->identity()]);
    if((int)$s->fetchColumn()===0) { echo "idle\n"; exit(0); }
    $maintenance=$runtime->config['maintenance']??null;
    if(!is_callable($maintenance) || $maintenance(true)!==true) { throw new Problem('verified_maintenance_required'); }
    $result=$runtime->manager->runNext($runtime->backup,$runtime->canExecute(...));
    if(($result['state']??'')==='succeeded') {
        if($maintenance(false)!==true) { throw new Problem('maintenance_release_requires_review'); }
    }
    // On partial failure/interruption keep maintenance enabled. Never auto-restore a database.
    echo json_encode($result,JSON_THROW_ON_ERROR),"\n";
    exit(($result['state']??'')==='failed'?1:0);
} catch (Problem $e) {
    fwrite(STDERR,$e->reason."\n"); exit(1);
} catch (Throwable) {
    fwrite(STDERR,"worker_unavailable_review_maintenance\n"); exit(1);
}
