<?php
declare(strict_types=1);
// Only on a locally provisioned disposable server. Never point this at the business DB.
if (getenv('QA_DISPOSABLE_DATABASE') !== '1') { fwrite(STDERR,"Disposable QA server required\n"); exit(2); }
require dirname(__DIR__) . '/vendor/autoload.php';

use OTPHP\TOTP;
use TitoLabs\DbManager\{ApprovalPolicy,ConnectionFactory,Manager,MysqlTarget,MySqlDumpBackup,Problem,SecondFactor,SqlPlan,State};

$checks=0;
function expect(bool $ok,string $message):void { global $checks;if(!$ok)throw new RuntimeException($message);$checks++; }
$port=(int)(getenv('QA_DB_PORT')?:3306);
$parameters=['host'=>'127.0.0.1','port'=>$port,'user'=>'root','password'=>getenv('QA_DB_PASSWORD')?:''];
$root=ConnectionFactory::mysql($parameters);
$suffix=bin2hex(random_bytes(5));$database='dbm_qa_'.$suffix;$restored='dbm_restore_'.$suffix;$user='dbmqa'.$suffix;
$temporary=sys_get_temp_dir().'/dbm-mysql-'.$suffix;
mkdir($temporary,0700);
$created=false;$userCreated=false;$restoreCreated=false;
try {
    $root->executeStatement("CREATE DATABASE `$database` CHARACTER SET utf8mb4");$created=true;
    $root->executeStatement("CREATE USER '$user'@'%' IDENTIFIED BY 'synthetic-qa-password'");$userCreated=true;
    $grant=str_replace('_','\\_',$database);
    $root->executeStatement("GRANT ALL PRIVILEGES ON `$grant`.* TO '$user'@'%'");
    $credentials=['host'=>'127.0.0.1','port'=>$port,'dbname'=>$database,'user'=>$user,'password'=>'synthetic-qa-password'];
    $connection=ConnectionFactory::mysql($credentials);
    $connection->executeStatement("CREATE TABLE items(id INT PRIMARY KEY,note VARCHAR(100) DEFAULT 'PRIVATE DEFAULT') ENGINE=InnoDB");
    $connection->executeStatement("INSERT INTO items VALUES(1,'synthetic value')");
    $target=new MysqlTarget($connection,'synthetic-installation-0001');
    $before=$target->schemaHash();
    expect($target->overview()['available'],'Database exists and is reachable');
    expect($target->tables('')['tables'][0]['name']==='items','Table discovery');
    expect(!str_contains(json_encode($target->table('items')),'PRIVATE DEFAULT'),'Metadata never exports defaults');
    expect(!str_contains(json_encode($target->table('items')),'synthetic value'),'Metadata never exports rows');
    $other=ConnectionFactory::mysql($credentials);
    $name='tito-db-'.substr(hash('sha256',$database),0,40);
    $other->fetchOne('SELECT GET_LOCK(?,0)',[$name]);
    try { $target->exclusive(fn()=>null); throw new RuntimeException('Lock bypass'); }
    catch(Problem $e) { expect($e->reason==='database_busy','Concurrent worker cannot acquire DB lock'); }
    $other->fetchOne('SELECT RELEASE_LOCK(?)',[$name]);
    try { $connection->executeStatement("INSERT INTO items VALUES(2,'a'); INSERT INTO items VALUES(3,'b')");throw new RuntimeException('Multi statement enabled'); }
    catch(\Doctrine\DBAL\Exception) { $checks++; }
    expect((int)$connection->fetchOne('SELECT COUNT(*) FROM items')===1,'Batch rejection has no side effects');

    $store=new State($temporary.'/state');$factor=new SecondFactor($store,random_bytes(32));
    $uri=$factor->provision('owner');parse_str(parse_url($uri,PHP_URL_QUERY),$otpParameters);$otp=TOTP::create($otpParameters['secret']);
    $store->db->exec('UPDATE factors SET enabled=1');
    $manager=new Manager($store,$target,new SqlPlan(),$factor);
    $row=$manager->upload('owner','001_extend.sql','CREATE TABLE applied(id INT PRIMARY KEY) ENGINE=InnoDB; INSERT INTO applied VALUES(7)');
    expect($target->schemaHash()===$before,'Uploading does not modify schema');
    $manager->approve('owner',$row['id'],$row['sha256'],$row['schema_hash'],$otp->now());
    $backup=new MySqlDumpBackup($connection,$target->identity(),getenv('QA_DUMP_BINARY')?:'/usr/bin/mysqldump',$temporary.'/backups',$credentials);
    $result=$manager->runNext($backup, static fn(string $actor):bool=>true);
    expect($result['state']==='succeeded','Real backup and SQL execution: '.json_encode($result));
    expect((int)$connection->fetchOne('SELECT id FROM applied')===7,'Statements actually applied');
    expect($target->schemaHash()!==$before,'Schema fingerprint changes');
    expect($manager->runNext($backup, static fn(string $actor):bool=>true)['processed']===0,'Successful job does not execute again');
    $dumps=glob($temporary.'/backups/*.sql');
    expect(count($dumps)===1 && hash_file('sha256',$dumps[0])===$store->migration($row['id'])['backup'],'Backup receipt matches private artifact');
    expect(!glob($temporary.'/backups/*.cnf'),'Temporary backup credentials removed');

    $root->executeStatement("CREATE DATABASE `$restored` CHARACTER SET utf8mb4");$restoreCreated=true;
    $environment=getenv();$environment['MYSQL_PWD']=$parameters['password'];
    $process=proc_open([getenv('QA_CLIENT_BINARY')?:'/usr/bin/mariadb','--no-defaults','--protocol=tcp','--host=127.0.0.1','--port='.(string)$port,'--user=root',$restored],
        [0=>['file',$dumps[0],'r'],1=>['pipe','w'],2=>['pipe','w']],$pipes,null,$environment);
    $stdout=stream_get_contents($pipes[1]);$stderr=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);
    expect(proc_close($process)===0,'Backup restores successfully on a different disposable database');
    $restore=ConnectionFactory::mysql($parameters+['dbname'=>$restored]);
    expect($restore->fetchOne('SELECT note FROM items WHERE id=1')==='synthetic value','Restored row matches original');
    expect((int)$restore->fetchOne("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='applied'")===0,'Backup predates migration');

    // Synthetic fixture advances the factor state without a real-time wait between separate scenarios.
    $store->db->exec('UPDATE factors SET last_step=-1');
    $row=$manager->upload('owner','002_partial.sql','CREATE TABLE partial(id INT) ENGINE=InnoDB; INSERT INTO table_that_does_not_exist VALUES(1)');
    $manager->approve('owner',$row['id'],$row['sha256'],$row['schema_hash'],$otp->now());
    $result=$manager->runNext($backup, static fn(string $actor):bool=>true);
    expect($result['state']==='failed','Real DDL partial failure reported');
    expect((int)$manager->detail($row['id'])['last_step']===1,'Partial DDL completion recorded');
    expect($manager->runNext($backup, static fn(string $actor):bool=>true)['processed']===0,'Failed SQL never automatically retries');
    expect((int)$connection->fetchOne('SELECT COUNT(*) FROM items')===1,'Unrelated fixture rows preserved');
    mkdir($temporary.'/public',0700);
    $setupConfig=['environment'=>'production','require_totp'=>true,'public_root'=>$temporary.'/public',
      'state_dir'=>$temporary.'/state','backup_dir'=>$temporary.'/backups','dump_binary'=>getenv('QA_DUMP_BINARY')?:'/usr/bin/mysqldump',
      'installation_id'=>'synthetic-installation-0001','key_base64'=>base64_encode(random_bytes(32)),
      'technical_principals'=>['tech:qa'=>['token_sha256'=>hash('sha256','dbm_'.str_repeat('b',64)),'expires_at'=>time()+3600,'active'=>true]],
      'operations_enabled'=>false,'db'=>$credentials];
    $setupRuntime=new \TitoLabs\DbManager\Runtime($setupConfig);
    $diagnostic=\TitoLabs\DbManager\SetupDiagnostics::web(static fn()=>$setupRuntime,$store);
    expect($diagnostic['database_scope']==='single_schema_verified','Wizard validates live single-schema scope');
    expect($diagnostic['backup_restore']==='not_certified_by_diagnostics_requires_isolated_restore_drill','Wizard never substitutes diagnostic for restore drill');
    $setupFile=$temporary.'/service-config.php';file_put_contents($setupFile,"<?php return ".var_export($setupConfig,true).";\n");chmod($setupFile,0600);
    $process=proc_open([PHP_BINARY,dirname(__DIR__).'/bin/hosting.php','service','--config='.$setupFile],
      [0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    fclose($pipes[0]);$serviceOutput=stream_get_contents($pipes[1]);$serviceError=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);
    expect(proc_close($process)===0&&trim($serviceOutput)==='service_ready_operations_disabled','Single permanent service works while operations disabled');
    expect((int)$store->db->query("SELECT COUNT(*) FROM runtime_checks WHERE name='cli'")->fetchColumn()===1,'CLI receipt delivered to wizard without temporary Cron');
    $rootTarget=new MysqlTarget(ConnectionFactory::mysql($parameters+['dbname'=>$database]),'synthetic-installation-0001');
    try { $rootTarget->exclusive(fn()=>null);throw new RuntimeException('Global database account accepted'); }
    catch(Problem $e) { expect($e->reason==='database_scoped_account_required','Global/root grants rejected'); }
    $isolatedStore=new State($temporary.'/isolated-policy');
    $isolatedFactor=new SecondFactor($isolatedStore,random_bytes(32));
    $isolated=new Manager($isolatedStore,$target,new SqlPlan(),$isolatedFactor,new ApprovalPolicy('staging',false,true));
    $r=$isolated->upload('owner','003_isolated.sql','CREATE TABLE policy_native(id INT) ENGINE=InnoDB');
    $isolated->approve('owner',$r['id'],$r['sha256'],$r['schema_hash'],'');
    expect($isolated->runNext($backup,fn()=>true)['state']==='succeeded','Real scoped DB/backup in isolated no-TOTP mode');
    expect((int)$connection->fetchOne("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='policy_native'")===1,'Isolated migration actually applied in QA');
    echo "PASS MariaDB: $checks checks — real scoped grants, lock, metadata, single statements, private dump+restore, application and partial failure.\n";
} finally {
    if($restoreCreated)$root->executeStatement("DROP DATABASE `$restored`");
    if($created)$root->executeStatement("DROP DATABASE `$database`");
    if($userCreated)$root->executeStatement("DROP USER '$user'@'%'");
    $iterator=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($temporary,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
    foreach($iterator as $file){$file->isDir()?rmdir($file->getPathname()):unlink($file->getPathname());}rmdir($temporary);
}
