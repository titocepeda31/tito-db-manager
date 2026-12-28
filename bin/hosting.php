<?php
declare(strict_types=1);
if(PHP_SAPI!=='cli'){http_response_code(404);exit;}
$action=$argv[1]??'check';$actor=$argv[2]??'';$configPath=null;
foreach(array_slice($argv,2) as $arg)if(str_starts_with($arg,'--config='))$configPath=substr($arg,9);
if(!in_array($action,['check','provision','enable','revoke','worker','service'],true)){fwrite(STDERR,"unknown_action\n");exit(2);}
if($action==='worker'){
    if($configPath===null){fwrite(STDERR,"private_config_required\n");exit(1);}
    putenv('TITO_DB_MANAGER_CONFIG='.$configPath);
    require __DIR__.'/worker.php';
    exit;
}
define('TITO_DB_MANAGER_SETUP',true);
require dirname(__DIR__).'/vendor/autoload.php';
use TitoLabs\DbManager\{Distribution,HostingEnrollment,Problem,Runtime,SetupDiagnostics};
try{
    if($action==='service'){
        if($configPath===null)throw new Problem('private_config_required');
        $runtime=Runtime::fromFile($configPath);SetupDiagnostics::cliReceipt($runtime);
        $enabled=$runtime->config['operations_enabled']??null;
        if(!is_bool($enabled))throw new Problem('explicit_operations_enablement_required');
        if(!$enabled){echo "service_ready_operations_disabled\n";exit(0);}
        // New process: the existing worker never inherits the local SETUP constant.
        putenv('TITO_DB_MANAGER_CONFIG='.$configPath);
        $process=proc_open([PHP_BINARY,__DIR__.'/worker.php'],[0=>['pipe','r'],1=>STDOUT,2=>STDERR],$pipes);
        if(!is_resource($process))throw new Problem('worker_process_unavailable');fclose($pipes[0]);exit(proc_close($process));
    }elseif($action==='check'){
        $checks=['php83_or_newer'=>PHP_VERSION_ID>=80300,'cli'=>true];
        foreach(['pdo_mysql','pdo_sqlite','sodium','mbstring'] as $ext)$checks[$ext]=extension_loaded($ext);
        $checks['proc_open']=function_exists('proc_open');$checks['flock']=function_exists('flock');
        $result=['state'=>in_array(false,$checks,true)?'requirements_missing':'requirements_ready','checks'=>$checks,'distribution'=>Distribution::verify(dirname(__DIR__))];
        if($configPath!==null){
            $runtime=Runtime::fromFile($configPath);SetupDiagnostics::cliReceipt($runtime);$runtime->target->overview();$runtime->target->exclusive(static fn()=>true);
            $result+=['configuration'=>'loaded','database_available'=>true,'database_scope'=>'verified','approval'=>$runtime->manager->approvalRequirements(),'dump_executable'=>is_executable($runtime->config['dump_binary']??'')];
        }
    }else{
        if($configPath===null)throw new Problem('private_config_required');
        $runtime=Runtime::fromFile($configPath);$path=$runtime->config['state_dir'].'/setup.lock';
        if(is_link($path))throw new Problem('private_lock_required');$handle=fopen($path,'c+');
        if(!$handle||!flock($handle,LOCK_EX|LOCK_NB))throw new Problem('setup_busy');chmod($path,0600);
        try{$setup=new HostingEnrollment($runtime->state,$runtime->factor,$runtime->config['allowed_actors'],$runtime->config['state_dir']);$result=$setup->$action($actor);}
        finally{flock($handle,LOCK_UN);fclose($handle);}
    }
    echo json_encode($result,JSON_THROW_ON_ERROR),"\n";exit(($result['state']??'')==='requirements_missing'?1:0);
}catch(Problem $error){fwrite(STDERR,$error->reason."\n");exit(1);}catch(Throwable){fwrite(STDERR,"private_hosting_operation_unavailable\n");exit(1);}
