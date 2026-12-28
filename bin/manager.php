<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
define('TITO_DB_MANAGER_SETUP',true); // Private enrolment/recovery, never SQL execution.
require dirname(__DIR__) . '/vendor/autoload.php';

use TitoLabs\DbManager\{Problem,Runtime};

try {
    $runtime = Runtime::load();
    $command = $argv[1] ?? '';
    $actor = $argv[2] ?? '';
    if (in_array($command, ['provision', 'enable', 'revoke'], true)
        && !in_array($actor, $runtime->config['allowed_actors'], true)) {
        throw new Problem('system_owner_required');
    }
    switch ($command) {
        case 'provision':
            // Contains the secret. Display only in the owner's private terminal, never in CI/chat/logs.
            echo $runtime->factor->provision($actor), "\n";
            break;
        case 'enable':
            fwrite(STDERR, "Código actual del autenticador (entrada privada): ");
            $runtime->factor->enable($actor, trim(fgets(STDIN) ?: ''));
            echo "factor_enabled\n";
            break;
        case 'revoke':
            $runtime->state->atomic(function () use ($runtime,$actor): void {
                $runtime->state->db->prepare('DELETE FROM factors WHERE actor=?')->execute([$actor]);
                $runtime->state->event($actor, 'factor_revoked_locally');
            });
            echo "factor_revoked\n";
            break;
        case 'resolve':
            $id = $argv[2] ?? '';
            $incident = $argv[3] ?? '';
            if (!preg_match('/^[a-f0-9]{32}$/D',$id) || !preg_match('/^[A-Za-z0-9_-]{3,80}$/D',$incident)) {
                throw new Problem('migration_and_reviewed_incident_required');
            }
            $runtime->state->atomic(function () use ($runtime,$id,$incident): void {
                $r=$runtime->state->migration($id);
                if(!in_array($r['state'],['failed','interrupted'],true)) { throw new Problem('failed_migration_required'); }
                $runtime->state->db->prepare("UPDATE migrations SET state='resolved' WHERE id=?")->execute([$id]);
                $runtime->state->event('local-operator','resolved:'.$incident,$id);
            });
            echo "resolved_without_retry_or_success_claim\n";
            break;
        case 'resume':
            $incident=$argv[2]??'';
            if(!preg_match('/^[A-Za-z0-9_-]{3,80}$/D',$incident)) { throw new Problem('reviewed_incident_required'); }
            $s=$runtime->state->db->prepare("SELECT COUNT(*) FROM migrations WHERE target=? AND state IN ('queued','running','failed','interrupted')");
            $s->execute([$runtime->target->identity()]);
            if((int)$s->fetchColumn()!==0) { throw new Problem('unfinished_migration_requires_review'); }
            $maintenance=$runtime->config['maintenance']??null;
            if(!is_callable($maintenance) || $maintenance(false)!==true) { throw new Problem('maintenance_release_requires_review'); }
            $runtime->state->event('local-operator','resumed:'.$incident);
            echo "maintenance_resumed\n";
            break;
        default:
            fwrite(STDERR,"Uso: manager.php provision|enable|revoke ACTOR; manager.php resolve ID INCIDENTE_REVISADO; manager.php resume INCIDENTE_REVISADO\n");
            exit(2);
    }
} catch (Problem $e) {
    fwrite(STDERR,$e->reason."\n"); exit(1);
} catch (Throwable) {
    fwrite(STDERR,"private_setup_unavailable\n"); exit(1);
}
