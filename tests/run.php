<?php
declare(strict_types=1);
require dirname(__DIR__) . '/vendor/autoload.php';

use OTPHP\TOTP;
use Slim\Factory\AppFactory;
use Slim\Psr7\Factory\ServerRequestFactory;
use TitoLabs\DbManager\{Api,ApprovalPolicy,Backup,HostingEnrollment,MaintenanceGate,Manager,Problem,SecondFactor,SqlPlan,State,Target};

final class FakeTarget implements Target
{
    public array $executed = [];
    public string $schema = 'initial';
    public bool $fail = false;
    public function __construct(private string $name = 'fake') {}
    public function identity(): string { return hash('sha256', $this->name); }
    public function schemaHash(): string { return hash('sha256', $this->schema); }
    public function overview(): array { return ['available'=>true,'schema_sha256'=>$this->schemaHash()]; }
    public function tables(string $after): array { return ['tables'=>[['name'=>'example']], 'next_after'=>null]; }
    public function table(string $name): array { return ['name'=>$name,'columns'=>[['name'=>'id','type'=>'int']]]; }
    public function exclusive(callable $work): mixed { return $work(); }
    public function execute(string $sql): void {
        if ($this->fail && count($this->executed) === 1) { throw new RuntimeException('synthetic private DB error'); }
        $this->executed[] = $sql;
    }
}
final class FakeBackup implements Backup
{
    public int $calls = 0;
    public bool $fail = false;
    public function create(string $target, string $migration): string {
        $this->calls++;
        if ($this->fail) { throw new Problem('backup_failed'); }
        return hash('sha256', 'synthetic backup');
    }
}

$checks = 0;
function check(bool $ok, string $message): void {
    global $checks;
    if (!$ok) { throw new RuntimeException($message); }
    $checks++;
}
function problem(string $reason, callable $fn): void {
    try { $fn(); } catch (Problem $e) { check($e->reason === $reason, "Expected $reason, received {$e->reason}"); return; }
    throw new RuntimeException("Expected failure: $reason");
}
$temporary = [];
function fixture(): array {
    global $temporary;
    $dir = sys_get_temp_dir() . '/tito-db-test-' . bin2hex(random_bytes(8));
    $temporary[] = $dir;
    $store = new State($dir);
    $factor = new SecondFactor($store, random_bytes(32));
    $uri = $factor->provision('owner:1');
    parse_str(parse_url($uri, PHP_URL_QUERY), $parameters);
    // Synthetic local fixture. Real enrolment goes through the CLI enable command.
    $store->db->exec('UPDATE factors SET enabled=1');
    $target = new FakeTarget();
    return [$store,$factor,$target,new Manager($store,$target,new SqlPlan(),$factor),TOTP::create($parameters['secret'])];
}
function approve(array $f, array $migration): void {
    [$store,,$target,$manager,$otp] = $f;
    $manager->approve('owner:1', $migration['id'], $migration['sha256'], $target->schemaHash(), $otp->now());
}

try {
    foreach(['development','staging','production'] as $env)check(ApprovalPolicy::fromConfig(['environment'=>$env])->requireTotp,'TOTP default');
    foreach([[],['environment'=>'unknown'],['environment'=>'production','require_totp'=>false],['environment'=>'staging','require_totp'=>false],['environment'=>'staging','require_totp'=>'false'],['environment'=>'staging','require_totp'=>null],['environment'=>'staging','isolated_environment'=>1]] as $bad){
        try{ApprovalPolicy::fromConfig($bad);throw new RuntimeException('Unsafe policy accepted');}catch(Problem){$checks++;}
    }
    foreach(['development','staging'] as $env){
        $f=fixture();[$store,$factor,$target]=$f;$store->db->exec('DELETE FROM factors');
        $manager=new Manager($store,$target,new SqlPlan(),$factor,new ApprovalPolicy($env,false,true));
        $row=$manager->upload('owner:1','001_policy.sql','CREATE TABLE a(id INT)');
        problem('migration_not_pending_or_changed',fn()=>$manager->approve('owner:1',$row['id'],str_repeat('0',64),$row['schema_hash'],''));
        $manager->approve('owner:1',$row['id'],$row['sha256'],$row['schema_hash'],'');
        check($store->migration($row['id'])['factor_version']===null,'No fabricated TOTP proof');
        check($manager->runNext(new FakeBackup(),fn()=>true)['state']==='succeeded','Isolated policy without TOTP');
        check((int)$store->db->query("SELECT COUNT(*) FROM audit WHERE event='approved_without_totp_".$env."'")->fetchColumn()===1,'Policy audited');
    }
    $f=fixture();[$store,$factor,$target]=$f;
    $manager=new Manager($store,$target,new SqlPlan(),$factor,new ApprovalPolicy('staging',false,true));
    $row=$manager->upload('owner:1','001_changed.sql','CREATE TABLE a(id INT)');$manager->approve('owner:1',$row['id'],$row['sha256'],$row['schema_hash'],'');
    $production=new Manager($store,$target,new SqlPlan(),$factor);
    check($production->runNext(new FakeBackup(),fn()=>true)['error']==='approval_policy_changed'&&!$target->executed,'Policy change revokes queue');
    $f=fixture();[$store,$factor]=$f;$store->db->exec('DELETE FROM factors');$dir=$temporary[array_key_last($temporary)];
    $setup=new HostingEnrollment($store,$factor,['owner:1'],$dir);$result=$setup->provision('owner:1');
    check(!str_contains(json_encode($result),'otpauth'),'Provision response excludes secret');
    check($setup->provision('owner:1')===$result,'Cron idempotency');
    problem('system_owner_required',fn()=>$setup->provision('other'));
    $artifact=$dir.'/setup/'.$result['enrollment_file'];$input=$dir.'/setup/'.$result['confirmation_file'];
    $secret=json_decode(file_get_contents($artifact),true)['manual_secret'];
    check((fileperms($artifact)&0777)===0600,'Enrolment file private');
    file_put_contents($input,json_encode(['code'=>TOTP::create($secret)->now()]));
    check($setup->enable('owner:1')['state']==='factor_enabled'&&!file_exists($artifact)&&!file_exists($input),'Private confirmation consumes files');
    check($setup->enable('owner:1')['state']==='already_enabled','Enable idempotency');
    $setup->revoke('owner:1');$setup->provision('owner:1');file_put_contents($input,'{"code":"000000"}');touch($input,time()-120);
    problem('fresh_private_confirmation_required',fn()=>$setup->enable('owner:1'));
    check(!file_exists($input),'Stale code not retried');
    $parser = new SqlPlan();
    $sql = "-- header\nCREATE TABLE example (id INT, note VARCHAR(30));\nINSERT INTO example VALUES (1,'a;b'); /* ignored ; */";
    check(count($parser->parse($sql)) === 2, 'Semicolons inside strings/comments must not split statements');
    check($parser->summary($sql)[0]['implicit_commit_possible'], 'DDL warning');
    check($parser->summary($sql)[1]['changes_data'], 'DML warning');
    foreach (["SET @x=1", "PREPARE x FROM 'SELECT 1'", "SELECT 1", "CREATE USER someone", "CALL p()", "TRUNCATE example"] as $bad) {
        try { $parser->parse($bad); throw new RuntimeException('Unsupported SQL accepted'); } catch (Problem) { $checks++; }
    }
    problem('dynamic_or_executable_sql_not_supported', fn()=>$parser->parse('/*!50000 DROP TABLE example */;'));
    problem('dynamic_or_executable_sql_not_supported', fn()=>$parser->parse("DELIMITER $$\nCREATE TABLE a(id int)$$"));
    problem('sql_utf8_max_256k_required', fn()=>$parser->parse(str_repeat('x',262145)));
    problem('sql_parse_error', fn()=>$parser->parse("CREATE TABLE x (id int;"));

    $f = fixture(); [$store,$factor,$target,$manager,$otp] = $f;
    check((fileperms($temporary[array_key_last($temporary)].'/control.sqlite') & 0777) === 0600, 'Private SQLite mode');
    $row = $manager->upload('owner:1','001_example.sql',$sql);
    check(!$target->executed && $row['state'] === 'pending', 'Upload must never execute');
    check(!str_contains($store->db->query('SELECT box FROM factors')->fetchColumn(), $otp->getSecret()), 'TOTP secret sealed');
    problem('migration_already_uploaded', fn()=>$manager->upload('owner:1','duplicate.sql',$sql));
    problem('sql_filename_required', fn()=>$manager->upload('owner:1','../x.php',$sql));
    problem('migration_not_pending_or_changed', fn()=>$manager->approve('owner:1',$row['id'],str_repeat('0',64),$target->schemaHash(),$otp->now()));
    problem('invalid_or_reused_factor', fn()=>$manager->approve('owner:1',$row['id'],$row['sha256'],$target->schemaHash(),'bad'));
    check((int)$store->db->query('SELECT failures FROM factors')->fetchColumn() === 1, 'Failed OTP attempt persists');
    approve($f,$row);
    check($manager->detail($row['id'])['state'] === 'queued' && !$target->executed, 'Approval queues only');
    $backup = new FakeBackup();
    $result = $manager->runNext($backup, static fn(string $actor):bool=>true);
    check($result['state'] === 'succeeded' && count($target->executed) === 2 && $backup->calls === 1, 'Worker executes individual statements after backup');
    check($manager->runNext($backup, static fn(string $actor):bool=>true)['processed'] === 0, 'No automatic replay');
    problem('migration_not_pending_or_changed', fn()=>approve($f,$row));
    $next = $manager->upload('owner:1','002_example.sql','ALTER TABLE example ADD flag INT');
    problem('invalid_or_reused_factor', fn()=>approve($f,$next));
    $other = new Manager($store,new FakeTarget('other'),new SqlPlan(),$factor);
    problem('migration_not_found', fn()=>$other->detail($row['id']));

    $f = fixture(); [,, $target,$manager] = $f;
    $r = $manager->upload('owner:1','001_drift.sql','CREATE TABLE a(id INT)');
    $target->schema = 'changed';
    problem('schema_changed_upload_review_again',fn()=>approve($f,$r));
    $r = $manager->review('owner:1',$r['id']);
    approve($f,$r);
    $target->schema = 'changed again';
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true)['error'] === 'schema_changed', 'Recheck drift inside worker');
    check(!$target->executed, 'Drift prevents SQL');

    $f = fixture(); [,, $target,$manager] = $f;
    $r = $manager->upload('owner:1','001_backup.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    $backup = new FakeBackup(); $backup->fail = true;
    check($manager->runNext($backup, static fn(string $actor):bool=>true)['error'] === 'backup_failed' && !$target->executed, 'Backup failure blocks SQL');

    $f = fixture(); [$store,, $target,$manager] = $f;
    $r = $manager->upload('owner:1','001_partial.sql','CREATE TABLE a(id INT); ALTER TABLE a ADD x INT'); approve($f,$r);
    $target->fail = true;
    $result = $manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true);
    check($result['state'] === 'failed' && !str_contains(json_encode($result), 'private DB'), 'SQL errors are private');
    check((int)$manager->detail($r['id'])['last_step'] === 1, 'Partial completion checkpoint');
    $r2 = $manager->upload('owner:1','002_blocked.sql','CREATE TABLE b(id INT)');
    problem('unfinished_migration_requires_review',fn()=>approve($f,$r2));
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true)['processed'] === 0 && count($target->executed) === 1,'No retry after partial failure');

    $f = fixture(); [$store,,$target,$manager,$otp] = $f;
    $r = $manager->upload('owner:1','001_rate.sql','CREATE TABLE a(id INT)');
    for($i=0;$i<5;$i++) { problem('invalid_or_reused_factor',fn()=>$manager->approve('owner:1',$r['id'],$r['sha256'],$target->schemaHash(),'not-a-code')); }
    problem('invalid_or_reused_factor',fn()=>approve($f,$r));
    check($manager->detail($r['id'])['state'] === 'pending','Rate limit blocks even correct OTP');

    $f = fixture(); [$store,,$target,$manager] = $f;
    $r = $manager->upload('owner:1','001_expired.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    $store->db->exec('UPDATE migrations SET approved_at=0');
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true)['error']==='approval_expired' && !$target->executed,'Stale approval blocks SQL');
    $f = fixture(); [$store,,$target,$manager] = $f;
    $r = $manager->upload('owner:1','001_integrity.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    $store->db->exec("UPDATE migrations SET sql='DROP TABLE a'");
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true)['error']==='file_integrity_failed' && !$target->executed,'Tampered stored SQL blocks execution');
    $f = fixture(); [$store,,$target,$manager] = $f;
    $r = $manager->upload('owner:1','001_interrupted.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    $store->db->exec("UPDATE migrations SET state='running'");
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true)['processed']===0 && $manager->detail($r['id'])['state']==='interrupted','Interrupted job is never blindly retried');

    $f = fixture(); [$store,,$target,$manager] = $f;
    $r = $manager->upload('owner:1','001_revoked.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    $store->db->exec('UPDATE factors SET enabled=0');
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>true)['error']==='approval_revoked' && !$target->executed,'Revoked second factor cancels queued approval');
    $f = fixture(); [,, $target,$manager] = $f;
    $r = $manager->upload('owner:1','001_disabled.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    check($manager->runNext(new FakeBackup(), static fn(string $actor):bool=>false)['error']==='approval_revoked' && !$target->executed,'Revalidate owner activity before executing');
    $f = fixture(); [$store,, $target,$manager] = $f;
    $r = $manager->upload('owner:1','001_during_backup.sql','CREATE TABLE a(id INT)'); approve($f,$r);
    $backup=new class($store) implements Backup {
        public function __construct(private State $store) {}
        public function create(string $target,string $migration):string {
            $this->store->db->exec('UPDATE factors SET enabled=0');
            return hash('sha256','synthetic backup');
        }
    };
    check($manager->runNext($backup, static fn(string $actor):bool=>true)['error']==='approval_revoked' && !$target->executed,'Revalidate approval again after backup');

    $gateDirectory=sys_get_temp_dir().'/tito-db-test-'.bin2hex(random_bytes(8));$temporary[]=$gateDirectory;
    $gate=new MaintenanceGate($gateDirectory,'/ops/db');
    check($gate->withShared(fn()=>true),'Normal writer enters maintenance gate');
    check($gate->withShared(fn()=>!$gate->set(true)),'Worker waits for in-flight requests to drain');
    check($gate->set(true),'Worker pauses after requests drain');
    problem('database_under_maintenance',fn()=>$gate->withShared(fn()=>true));
    unset($gate);
    $gate=new MaintenanceGate($gateDirectory,'/ops/db');
    problem('database_under_maintenance',fn()=>$gate->withShared(fn()=>true));
    check($gate->set(false) && $gate->withShared(fn()=>true),'Flag survives worker termination until explicit resume');

    $f = fixture(); [$technicalStore,$technicalFactor,$target,$manager] = $f;
    $technicalToken='dbm_'.str_repeat('a',64);
    $technicalRecord=['token_sha256'=>hash('sha256',$technicalToken),'active'=>true,'expires_at'=>time()+3600];
    $readToken='dbm_'.str_repeat('b',64);
    $readRecord=array_replace($technicalRecord,['token_sha256'=>hash('sha256',$readToken),'scope'=>'schema_read']);
    $prepareToken='dbm_'.str_repeat('d',64);
    $prepareRecord=array_replace($technicalRecord,['token_sha256'=>hash('sha256',$prepareToken),'scope'=>'migration_prepare']);
    $otherToken='dbm_'.str_repeat('e',64);
    $otherRecord=array_replace($prepareRecord,['token_sha256'=>hash('sha256',$otherToken)]);
    $technical=new \TitoLabs\DbManager\TechnicalAccess(['tech:agent'=>$technicalRecord,'tech:reader'=>$readRecord,'tech:prepare'=>$prepareRecord,'tech:other'=>$otherRecord]);
    $technicalApp=AppFactory::create();
    (new Api($manager,$target,$technical->authenticate(...),$technical->actors(),$technical->allowsRequest(...),$technical->canExecute(...)))->register($technicalApp);
    $technicalCall=static function(string $token,string $path='database',string $method='GET',?array $body=null)use($technicalApp){
        $req=(new ServerRequestFactory())->createServerRequest($method,'https://example.invalid/ops/db/'.$path)->withHeader('Authorization','Bearer '.$token)->withAttribute('actor','tech:agent');
        if($body!==null){$req=$req->withHeader('Content-Type','application/json');$req->getBody()->write(json_encode($body));}
        return $technicalApp->handle($req);
    };
    check($technicalCall('pos-session-token')->getStatusCode()===401,'POS session never authenticates technical API');
    foreach(['database','tables','tables/example','migrations'] as $path)check($technicalCall($technicalToken,$path)->getStatusCode()===200,'Technical metadata/history API');
    $technicalUpload=$technicalCall($technicalToken,'migrations','POST',['filename'=>'technical.sql','sql'=>'CREATE TABLE technical_fixture(id INT)']);
    check($technicalUpload->getStatusCode()===201,'Technical upload API');
    $technicalId=json_decode((string)$technicalUpload->getBody(),true)['id'];
    check($technicalCall($technicalToken,'migrations/'.$technicalId.'/review','POST',[])->getStatusCode()===200,'Technical review API');
    check($technicalCall($technicalToken,'migrations/'.$technicalId.'/approve','POST',['sha256'=>str_repeat('a',64),'schema_sha256'=>$target->schemaHash(),'code'=>'000000','confirm'=>'APPLY'])->getStatusCode()!==202,'Technical bearer alone cannot bypass hash/TOTP');
    foreach(['database','tables','tables/example'] as $path)check($technicalCall($readToken,$path)->getStatusCode()===200,'Schema reader metadata API');
    foreach(['migrations','migrations/'.$technicalId,'setup','tables/example/extra'] as $path)check($technicalCall($readToken,$path)->getStatusCode()===403,'Schema reader denied non-schema GET');
    foreach(['database','tables','tables/example','migrations','migrations/'.$technicalId.'/review','migrations/'.$technicalId.'/approve'] as $path)check($technicalCall($readToken,$path,'POST',[])->getStatusCode()===403,'Schema reader denied all POST');
    check(!$technical->canExecute('tech:reader') && $technical->operatorActors()===['tech:agent'],'Schema reader cannot execute worker or enroll CLI');
    $preparedName='113_synthetic--'.str_repeat('f',40).'.sql';
    $preparedSql='CREATE TABLE prepared_fixture(id INT)';
    check($technicalCall($prepareToken,'migrations','POST',['filename'=>'unversioned.sql','sql'=>$preparedSql])->getStatusCode()===422,'Preparer requires versioned filename');
    $prepared=$technicalCall($prepareToken,'migrations','POST',['filename'=>$preparedName,'sql'=>$preparedSql]);
    check($prepared->getStatusCode()===201 && !$target->executed,'Preparer stages without executing');
    $preparedRow=json_decode((string)$prepared->getBody(),true);$preparedId=$preparedRow['id'];
    check($preparedRow['state']==='pending' && $preparedRow['uploader']==='tech:prepare','Own candidate identified');
    check($technicalCall($prepareToken,'migrations/'.$preparedId)->getStatusCode()===200,'Own detail');
    check($technicalCall($prepareToken,'migrations/'.$preparedId.'/review','POST',[])->getStatusCode()===200,'Own review');
    foreach([[$prepareToken,$technicalId],[$otherToken,$preparedId]] as [$token,$id]){
        check($technicalCall($token,'migrations/'.$id)->getStatusCode()===404,'No detail of another actor candidate');
        check($technicalCall($token,'migrations/'.$id.'/review','POST',[])->getStatusCode()===404,'No review of another actor candidate');
    }
    check($technicalCall($prepareToken,'migrations')->getStatusCode()===403,'No global migration listing');
    check($technicalCall($prepareToken,'migrations/'.$preparedId.'/approve','POST',['sha256'=>$preparedRow['sha256'],'schema_sha256'=>$preparedRow['schema_hash'],'code'=>'000000','confirm'=>'APPLY'])->getStatusCode()===403,'Preparer never approves');
    check(!$technical->canExecute('tech:prepare') && $technical->operatorActors()===['tech:agent'],'Preparer not worker or setup operator');
    check($technicalCall($prepareToken,'migrations','POST',['filename'=>$preparedName,'sql'=>$preparedSql])->getStatusCode()===409,'No repeat candidate');
    for($n=1;$n<5;$n++)check($technicalCall($prepareToken,'migrations','POST',['filename'=>'113_candidate_'.$n.'--'.str_repeat('f',40).'.sql','sql'=>'CREATE TABLE candidate_'.$n.'(id INT)'])->getStatusCode()===201,'Bounded preparer quota');
    check($technicalCall($prepareToken,'migrations','POST',['filename'=>'113_quota_extra--'.str_repeat('f',40).'.sql','sql'=>'CREATE TABLE quota_extra(id INT)'])->getStatusCode()===429,'Preparation quota enforced');
    $opUri=$technicalFactor->provision('tech:agent');parse_str(parse_url($opUri,PHP_URL_QUERY),$opParams);
    $technicalStore->db->exec("UPDATE factors SET enabled=1 WHERE actor='tech:agent'");
    $approval=$technicalCall($technicalToken,'migrations/'.$preparedId.'/approve','POST',['sha256'=>$preparedRow['sha256'],'schema_sha256'=>$preparedRow['schema_hash'],'code'=>TOTP::create($opParams['secret'])->now(),'confirm'=>'APPLY']);
    check($approval->getStatusCode()===202 && !$target->executed,'Distinct human operator queues with TOTP');
    $preparedBackup=new FakeBackup();
    check($manager->runNext($preparedBackup,$technical->canExecute(...))['state']==='succeeded' && $preparedBackup->calls===1 && count($target->executed)===1,'Worker backs up and executes human-approved candidate');
    $target->executed=[];
    $panel=$technicalApp->handle((new ServerRequestFactory())->createServerRequest('GET','https://example.invalid/ops/db/approval'));
    check($panel->getStatusCode()===200 && str_contains($panel->getHeaderLine('Content-Security-Policy'),"frame-ancestors 'none'") && !str_contains((string)$panel->getBody(),$technicalToken),'Static approval panel without credentials');
    $insecurePanel=$technicalApp->handle((new ServerRequestFactory())->createServerRequest('GET','http://example.invalid/ops/db/approval'));
    check($insecurePanel->getStatusCode()===403,'Approval UI HTTPS only');
    check($technicalCall('dbm_'.str_repeat('c',64))->getStatusCode()===401,'Unknown technical token denied');
    foreach([['active'=>false],['expires_at'=>time()-1]] as $change){
        $disabledReader=new \TitoLabs\DbManager\TechnicalAccess(['tech:reader'=>array_replace($readRecord,$change)]);
        $req=(new ServerRequestFactory())->createServerRequest('GET','https://example.invalid/ops/db/database')->withHeader('Authorization','Bearer '.$readToken);
        check($disabledReader->authenticate($req)===null && !$disabledReader->allowsRequest('tech:reader','GET','database'),'Revoked or expired reader denied');
    }
    foreach(['admin',null,true] as $invalidScope)problem('invalid_technical_principal',fn()=>new \TitoLabs\DbManager\TechnicalAccess(['tech:reader'=>array_replace($readRecord,['scope'=>$invalidScope])]));
    $setupApp=AppFactory::create();
    (new \TitoLabs\DbManager\SetupApi(fn()=>['access'=>$technical],'https://example.invalid'))->register($setupApp);
    foreach(['redeem','status','begin','confirm','finish','cancel'] as $action){
        $req=(new ServerRequestFactory())->createServerRequest('POST','https://example.invalid/ops/db/setup/'.$action)->withHeader('Origin','https://example.invalid')->withHeader('Content-Type','application/json')->withHeader('Authorization','Bearer '.$readToken);
        $req->getBody()->write('{}');
        $res=$setupApp->handle($req);
        $prepareRes=$setupApp->handle($req->withHeader('Authorization','Bearer '.$prepareToken));
        check($prepareRes->getStatusCode()===403,'Preparer denied setup');
        check($res->getStatusCode()===403 && json_decode((string)$res->getBody(),true)['error']==='technical_scope_forbidden','Schema reader denied setup before state access');
    }
    // Delegated approval is separate from operator/factor permissions; default and production fail closed.
    $devToken='dbm_'.str_repeat('9',64);
    $devRecord=array_replace($technicalRecord,['token_sha256'=>hash('sha256',$devToken),'scope'=>'migration_dev']);
    $devActor='tech:dev-agent';
    $devReq=(new ServerRequestFactory())->createServerRequest('GET','https://example.invalid/ops/db/database')->withHeader('Authorization','Bearer '.$devToken);
    foreach([null,new ApprovalPolicy('production'),new ApprovalPolicy('development',true,true),new ApprovalPolicy('staging',false,true)] as $closedPolicy){
        $closed=new \TitoLabs\DbManager\TechnicalAccess([$devActor=>$devRecord],$closedPolicy);
        check($closed->authenticate($devReq)===null&&!$closed->canExecuteMigration($devActor),'Dev credential inactive outside isolated development without TOTP');
        check(!$closed->allowsRequest($devActor,'POST','migrations/'.str_repeat('a',32).'/approve-development'),'Dev endpoint denied outside policy');
    }
    $devPolicy=new ApprovalPolicy('development',false,true);
    $devAccess=new \TitoLabs\DbManager\TechnicalAccess([$devActor=>$devRecord,'tech:prepare'=>$prepareRecord,'tech:agent'=>$technicalRecord],$devPolicy);
    check($devAccess->authenticate($devReq)===$devActor && $devAccess->canExecuteMigration($devActor),'Isolated dev credential active for worker');
    check(!$devAccess->canExecute($devActor)&&!in_array($devActor,$devAccess->operatorActors(),true),'Dev credential cannot enroll or become human operator');
    [$devStore,$devFactor,$devTarget]=fixture();
    $devManager=new Manager($devStore,$devTarget,new SqlPlan(),$devFactor,$devPolicy);
    $devApp=AppFactory::create();
    (new Api($devManager,$devTarget,$devAccess->authenticate(...),$devAccess->actors(),$devAccess->allowsRequest(...),$devAccess->canExecute(...),$devAccess->canApproveDevelopment(...)))->register($devApp);
    $devCall=static function(string $token,string $path,string $method='GET',?array $body=null)use($devApp){
        $req=(new ServerRequestFactory())->createServerRequest($method,'https://example.invalid/ops/db/'.$path)->withHeader('Authorization','Bearer '.$token);
        if($body!==null){$req=$req->withHeader('Content-Type','application/json');$req->getBody()->write(json_encode($body));}
        return $devApp->handle($req);
    };
    $other=$devManager->upload('tech:prepare','120_other--'.str_repeat('f',40).'.sql','CREATE TABLE other_fixture(id INT)',true);
    $uploaded=$devCall($devToken,'migrations','POST',['filename'=>'121_dev--'.str_repeat('f',40).'.sql','sql'=>'CREATE TABLE dev_fixture(id INT)']);
    check($uploaded->getStatusCode()===201,'Dev actor stages versioned candidate');
    $devRow=json_decode((string)$uploaded->getBody(),true);
    $devPath='migrations/'.$devRow['id'];
    $devBody=['sha256'=>$devRow['sha256'],'schema_sha256'=>$devRow['schema_hash'],'confirm'=>'APPLY'];
    check($devCall($devToken,'migrations')->getStatusCode()===403,'Dev cannot list global candidates');
    check($devCall($devToken,$devPath.'/approve','POST',$devBody)->getStatusCode()===403,'Dev cannot use operator approval');
    check($devCall($prepareToken,$devPath.'/approve-development','POST',$devBody)->getStatusCode()===403,'Prepare-only cannot approve');
    check($devCall($technicalToken,$devPath.'/approve-development','POST',$devBody)->getStatusCode()===403,'Operator does not use delegated endpoint');
    check($devCall($devToken,'migrations/'.$other['id'].'/approve-development','POST',['sha256'=>$other['sha256'],'schema_sha256'=>$other['schema_hash'],'confirm'=>'APPLY'])->getStatusCode()===404,'Dev cannot approve other actor candidate');
    check($devCall($devToken,$devPath.'/approve-development','POST',array_replace($devBody,['confirm'=>'NO']))->getStatusCode()!==202,'Explicit APPLY required');
    check($devCall($devToken,$devPath.'/approve-development','POST',array_replace($devBody,['sha256'=>str_repeat('0',64)]))->getStatusCode()===409,'Exact SQL hash required');
    $devTarget->schema='changed';
    check($devCall($devToken,$devPath.'/approve-development','POST',$devBody)->getStatusCode()===409,'Schema drift requires new review and consent');
    $devTarget->schema='initial';
    problem('isolated_development_required',fn()=>(new Manager($devStore,$devTarget,new SqlPlan(),$devFactor))->approveDevelopment($devActor,$devRow['id'],$devRow['sha256'],$devRow['schema_hash']));
    check($devCall($devToken,$devPath.'/approve-development','POST',$devBody)->getStatusCode()===202&&!$devTarget->executed,'Explicit delegated request queues only');
    check($devCall($devToken,$devPath.'/approve-development','POST',$devBody)->getStatusCode()===409,'Repeated approval rejected');
    $devBackup=new FakeBackup();
    check($devManager->runNext($devBackup,$devAccess->canExecuteMigration(...))['state']==='succeeded'&&$devBackup->calls===1&&count($devTarget->executed)===1,'Worker backs up and executes delegated candidate');
    check((int)$devStore->db->query("SELECT COUNT(*) FROM audit WHERE event='approved_delegated_development'")->fetchColumn()===1,'Delegated approval separately audited');
    $devRevoked=new \TitoLabs\DbManager\TechnicalAccess([$devActor=>array_replace($devRecord,['active'=>false])],$devPolicy);
    check(!$devRevoked->canExecuteMigration($devActor),'Revoked dev actor fails worker authorization');

    $revoked=new \TitoLabs\DbManager\TechnicalAccess(['tech:agent'=>array_replace($technicalRecord,['active'=>false])]);
    check(!$revoked->canExecute('tech:agent'),'Worker rejects revoked technical identity');
    $f=fixture(); [,, $target,$manager]=$f;
    $app = AppFactory::create();
    (new Api($manager,$target,fn($request)=>$request->getAttribute('actor'),['owner:1']))->register($app);
    $requests = new ServerRequestFactory();
    $call = static function(string $path, string $method='GET', ?string $body=null, ?string $actor='owner:1', bool $auth=true, string $scheme='https') use($app,$requests) {
        $req=$requests->createServerRequest($method,$scheme.'://example.invalid/ops/db/'.$path)->withAttribute('actor',$actor);
        if($auth) $req=$req->withHeader('Authorization','Bearer synthetic-session-token');
        if($body!==null) { $req=$req->withHeader('Content-Type','application/json'); $req->getBody()->write($body); }
        return $app->handle($req);
    };
    check($call('database',auth:false)->getStatusCode()===401,'Missing session denied');
    check($call('database',actor:'tenant-admin:1')->getStatusCode()===403,'Tenant admin is not system owner');
    check($call('database',scheme:'http')->getStatusCode()===403,'HTTPS required');
    $response=$call('database');
    check($response->getStatusCode()===200 && $response->getHeaderLine('Cache-Control')==='no-store','Metadata authorized and private');
    check($call('database?sql=DROP%20TABLE%20a')->getStatusCode()===422,'No query SQL');
    check($call('migrations','POST','not json')->getStatusCode()===422,'Malformed JSON denied');
    check($call('migrations','POST',json_encode(['filename'=>'001_http.sql','sql'=>'CREATE TABLE a(id INT)','database'=>'other']))->getStatusCode()===422,'Client cannot choose target');
    $response=$call('migrations','POST',json_encode(['filename'=>'001_http.sql','sql'=>'CREATE TABLE a(id INT)']));
    check($response->getStatusCode()===201 && !$target->executed,'HTTP upload only');
    $app->add($gate->middleware(...));
    $gate->set(true);
    check($call('database')->getStatusCode()===200,'Owner diagnostics accessible while host paused');
    $outside=$requests->createServerRequest('POST','https://example.invalid/sales');
    check($app->handle($outside)->getStatusCode()===503,'Business routes blocked during maintenance');
    $gate->set(false);
    foreach([true,false] as $required){
        $f=fixture();[$store,$factor,$target]=$f;
        $mgr=new Manager($store,$target,new SqlPlan(),$factor,new ApprovalPolicy($required?'production':'staging',$required,!$required));
        $papp=AppFactory::create();(new Api($mgr,$target,fn($r)=>$r->getAttribute('actor'),['owner:1']))->register($papp);
        $pcall=static function(string $path,string $method='GET',?array $body=null,string $actor='owner:1',bool $auth=true)use($papp,$requests){
            $r=$requests->createServerRequest($method,'https://example.invalid/ops/db/'.$path)->withAttribute('actor',$actor);
            if($auth)$r=$r->withHeader('Authorization','Bearer synthetic-policy-session');
            if($body!==null){$r=$r->withHeader('Content-Type','application/json');$r->getBody()->write(json_encode($body));}
            return $papp->handle($r);
        };
        check($pcall('database',auth:false)->getStatusCode()===401,'Session still required');
        check($pcall('database',actor:'tenant-admin:2')->getStatusCode()===403,'Explicit owner still required');
        $meta=json_decode((string)$pcall('database')->getBody(),true);check($meta['approval']['require_totp']===$required,'Server policy metadata');
        $r=json_decode((string)$pcall('migrations','POST',['filename'=>'001_http_policy.sql','sql'=>'CREATE TABLE a(id INT)'])->getBody(),true);
        $body=['sha256'=>$r['sha256'],'schema_sha256'=>$r['schema_hash'],'confirm'=>'APPLY'];
        check($pcall('migrations/'.$r['id'].'/approve','POST',$body+['require_totp'=>false])->getStatusCode()===422,'Client override rejected');
        check($pcall('migrations/'.$r['id'].'/approve','POST',$body)->getStatusCode()===($required?422:202),'Code omitted only by isolated policy');
        check(!$target->executed,'HTTP never executes migrations');
    }
    $f=fixture();[$store,$factor,$target]=$f;$r=$f[3]->upload('owner:1','001_legacy.sql','CREATE TABLE a(id INT)');approve($f,$r);
    $store->db->exec('ALTER TABLE migrations DROP COLUMN approval_policy');$upgraded=new State($temporary[array_key_last($temporary)]);
    check($upgraded->migration($r['id'])['approval_policy']===null,'SQLite upgrade preserves old jobs');
    check((new Manager($upgraded,$target,new SqlPlan(),$factor))->runNext(new FakeBackup(),fn()=>true)['error']==='approval_policy_changed'&&!$target->executed,'Legacy queue not silently trusted');
    echo "PASS: $checks checks — SQL boundaries, OTP/replay/rate, owner/HTTPS, file/target binding, queue, backup gates, drift, partial failure and no retries.\n";
} finally {
    foreach ($temporary as $dir) {
        $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
        foreach($it as $file){$file->isDir()&&!$file->isLink()?rmdir($file->getPathname()):unlink($file->getPathname());}
        rmdir($dir);
    }
}
