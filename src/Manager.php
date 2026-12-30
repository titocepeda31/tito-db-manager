<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use PDO;
use Throwable;

final class Manager
{
    private ApprovalPolicy $policy;
    public function __construct(
        private State $store,
        private Target $target,
        private SqlPlan $planner,
        private SecondFactor $factor,
        ?ApprovalPolicy $policy=null,
    ) {$this->policy=$policy??new ApprovalPolicy('production');}

    public function approvalRequirements():array{return $this->policy->description();}

    public function upload(string $actor, string $filename, string $sql, bool $restricted = false): array
    {
        if (!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,119}\.sql$/D', $filename)) {
            throw new Problem('sql_filename_required');
        }
        if ($restricted && !preg_match('/^[0-9]{3,4}_[a-z0-9_]{1,65}--[a-f0-9]{40}\.sql$/D', $filename)) {
            throw new Problem('versioned_migration_filename_required');
        }
        $plan = $this->planner->parse($sql);
        $id = bin2hex(random_bytes(16));
        $sha = hash('sha256', $sql);
        $schema = $this->target->schemaHash();
        $this->store->atomic(function () use ($actor, $filename, $sql, $id, $sha, $schema, $plan, $restricted): void {
            if ($restricted) {
                $quota=$this->store->db->prepare("SELECT COUNT(*) FROM migrations WHERE uploader=? AND target=? AND (state='pending' OR created_at>=?)");
                $quota->execute([$actor,$this->target->identity(),time()-3600]);
                if ((int)$quota->fetchColumn()>=5) throw new Problem('preparation_quota_exceeded',429);
            }
            try {
                $this->store->db->prepare('INSERT INTO migrations(id,target,filename,sha256,sql,schema_hash,statements,uploader,created_at) VALUES(?,?,?,?,?,?,?,?,?)')
                    ->execute([$id, $this->target->identity(), $filename, $sha, $sql, $schema, count($plan), $actor, time()]);
            } catch (\PDOException $e) {
                if ($e->getCode() === '23000') {
                    throw new Problem('migration_already_uploaded', 409);
                }
                throw $e;
            }
            $this->store->event($actor, 'uploaded', $id);
        });
        return $this->detail($id);
    }

    public function listing(): array
    {
        $s = $this->store->db->prepare('SELECT id,filename,sha256,schema_hash,statements,state,created_at,last_step,error FROM migrations WHERE target=? ORDER BY created_at DESC,id DESC LIMIT 100');
        $s->execute([$this->target->identity()]);
        return ['migrations' => $s->fetchAll(PDO::FETCH_ASSOC)];
    }

    public function detail(string $id, ?string $onlyUploader = null): array
    {
        $r = $this->row($id, $onlyUploader);
        unset($r['target'], $r['backup'], $r['factor_version'],$r['approval_policy']);
        $r['plan'] = $this->planner->summary($r['sql']);
        return $r;
    }

    public function review(string $actor, string $id, bool $restricted = false): array
    {
        $hash = $this->target->schemaHash();
        $this->store->atomic(function () use ($actor, $id, $hash, $restricted): void {
            if ($this->row($id, $restricted ? $actor : null)['state'] !== 'pending') {
                throw new Problem('migration_not_pending_or_changed', 409);
            }
            $this->store->db->prepare('UPDATE migrations SET schema_hash=? WHERE id=?')->execute([$hash, $id]);
            $this->store->event($actor, 'review_refreshed', $id);
        });
        return $this->detail($id, $restricted ? $actor : null);
    }

    private function row(string $id, ?string $onlyUploader = null): array
    {
        $r = $this->store->migration($id);
        if (!hash_equals($r['target'], $this->target->identity()) || ($onlyUploader !== null && !hash_equals($r['uploader'], $onlyUploader))) {
            throw new Problem('migration_not_found', 404);
        }
        return $r;
    }

    public function approve(string $actor, string $id, string $sha, string $schema, string $code): array
    {
        return $this->queue($actor,$id,$sha,$schema,$code,false);
    }

    /** Explicit delegated approval; never a production/operator TOTP substitute. */
    public function approveDevelopment(string $actor,string $id,string $sha,string $schema):array
    {
        if ($this->policy->environment!=='development' || !$this->policy->isolated || $this->policy->requireTotp) {
            throw new Problem('isolated_development_required',403);
        }
        return $this->queue($actor,$id,$sha,$schema,'',true);
    }

    private function queue(string $actor,string $id,string $sha,string $schema,string $code,bool $development):array
    {
        $current = $this->target->schemaHash();
        // Invalid OTP attempts must survive transaction commit, including concurrent requests.
        $result = $this->store->atomic(function () use ($actor, $id, $sha, $schema, $code, $current, $development): string {
            $r = $this->row($id,$development?$actor:null);
            if ($development && !preg_match('/^[0-9]{3,4}_[a-z0-9_]{1,65}--[a-f0-9]{40}\.sql$/D',$r['filename'])) {
                throw new Problem('versioned_migration_filename_required');
            }
            if ($r['state'] !== 'pending' || !hash_equals($r['sha256'], $sha)) {
                throw new Problem('migration_not_pending_or_changed', 409);
            }
            if (!hash_equals($r['schema_hash'], $schema) || !hash_equals($schema, $current)) {
                throw new Problem('schema_changed_upload_review_again', 409);
            }
            $s = $this->store->db->prepare("SELECT COUNT(*) FROM migrations WHERE target=? AND state IN ('queued','running','failed','interrupted')");
            $s->execute([$this->target->identity()]);
            if ((int) $s->fetchColumn() !== 0) {
                throw new Problem('unfinished_migration_requires_review', 409);
            }
            if ($this->policy->requireTotp && !$this->factor->consume($actor, $code, time())) {
                $this->store->event($actor, 'factor_rejected', $id);
                return 'invalid_or_reused_factor';
            }
            $version=null;
            if($this->policy->requireTotp){
                $s=$this->store->db->prepare('SELECT box FROM factors WHERE actor=? AND enabled=1');$s->execute([$actor]);
                $version=hash('sha256',(string)$s->fetchColumn());
            }
            $this->store->db->prepare("UPDATE migrations SET state='queued',approver=?,approved_at=?,factor_version=?,approval_policy=? WHERE id=?")
                ->execute([$actor,time(),$version,$this->policy->fingerprint(),$id]);
            $this->store->event($actor,$development?'approved_delegated_development':($this->policy->requireTotp?'approved':'approved_without_totp_'.$this->policy->environment),$id);
            return 'queued';
        });
        if ($result !== 'queued') {
            throw new Problem($result, 403);
        }
        return ['id' => $id, 'state' => 'queued'];
    }

    /** CLI only. Host invokes under one private flock; backup is mandatory. */
    public function runNext(Backup $backup, callable $authorize): array
    {
        if (PHP_SAPI !== 'cli') {
            throw new Problem('worker_is_cli_only', 403);
        }
        return $this->target->exclusive(function () use ($backup, $authorize): array {
            $r = $this->store->atomic(function (): ?array {
                $q = $this->store->db->prepare("SELECT * FROM migrations WHERE target=? AND state IN ('running','queued','failed','interrupted') ORDER BY approved_at,id LIMIT 1");
                $q->execute([$this->target->identity()]);
                $row = $q->fetch(PDO::FETCH_ASSOC);
                if (!$row) {
                    return null;
                }
                if ($row['state'] === 'running') {
                    $this->store->db->prepare("UPDATE migrations SET state='interrupted',error='worker_interrupted' WHERE id=?")->execute([$row['id']]);
                    $this->store->event('worker', 'interrupted', $row['id']);
                    return null;
                }
                if ($row['state'] !== 'queued') {
                    return null;
                }
                $this->store->db->prepare("UPDATE migrations SET state='running' WHERE id=?")->execute([$row['id']]);
                return $row;
            });
            if (!$r) {
                return ['processed' => 0];
            }
            try {
                if (time() - (int) $r['approved_at'] > 300) {
                    throw new Problem('approval_expired');
                }
                $this->checkApproval($r, $authorize);
                if (!hash_equals($r['sha256'], hash('sha256', $r['sql']))) {
                    throw new Problem('file_integrity_failed');
                }
                if (!hash_equals($r['schema_hash'], $this->target->schemaHash())) {
                    throw new Problem('schema_changed');
                }
                $statements = $this->planner->parse($r['sql']);
                $receipt = $backup->create($this->target->identity(), $r['id']);
                if (!preg_match('/^[a-f0-9]{64}$/D', $receipt)) {
                    throw new Problem('verified_backup_required');
                }
                $this->store->db->prepare('UPDATE migrations SET backup=? WHERE id=?')->execute([$receipt, $r['id']]);
                if (!hash_equals($r['schema_hash'], $this->target->schemaHash())) {
                    throw new Problem('schema_changed_during_backup');
                }
                $this->checkApproval($r, $authorize);
                foreach ($statements as $i => $sql) {
                    $this->target->execute($sql);
                    $this->store->db->prepare('UPDATE migrations SET last_step=? WHERE id=?')->execute([$i + 1, $r['id']]);
                }
                $this->store->db->prepare("UPDATE migrations SET state='succeeded',completed_at=? WHERE id=?")->execute([time(), $r['id']]);
                $this->store->event('worker', 'succeeded', $r['id']);
                return ['processed' => 1, 'id' => $r['id'], 'state' => 'succeeded'];
            } catch (Throwable $e) {
                $reason = $e instanceof Problem ? $e->reason : 'execution_failed_review_partial_changes';
                $this->store->db->prepare("UPDATE migrations SET state='failed',error=?,completed_at=? WHERE id=?")->execute([$reason, time(), $r['id']]);
                $this->store->event('worker', 'failed', $r['id']);
                return ['processed' => 1, 'id' => $r['id'], 'state' => 'failed', 'error' => $reason];
            }
        });
    }

    private function checkApproval(array $row, callable $authorize): void
    {
        if(!is_string($row['approval_policy']??null)||!hash_equals($this->policy->fingerprint(),$row['approval_policy']))throw new Problem('approval_policy_changed');
        if($authorize($row['approver'])!==true)throw new Problem('approval_revoked');
        if(!$this->policy->requireTotp){
            if($row['factor_version']!==null)throw new Problem('approval_policy_changed');
            return;
        }
        $s = $this->store->db->prepare('SELECT box FROM factors WHERE actor=? AND enabled=1');
        $s->execute([$row['approver']]);
        $box = $s->fetchColumn();
        if (!is_string($box) || !hash_equals((string) $row['factor_version'], hash('sha256', $box))) {
            throw new Problem('approval_revoked');
        }
    }
}
