<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

final class SetupDiagnostics
{
    public static function cliReceipt(Runtime $runtime):void
    {
        $checks=['php83_or_newer'=>PHP_VERSION_ID>=80300];
        foreach(['pdo_mysql','pdo_sqlite','sodium','mbstring'] as $ext)$checks[$ext]=extension_loaded($ext);
        $checks['proc_open']=function_exists('proc_open');$checks['flock']=function_exists('flock');
        $runtime->state->db->prepare('INSERT INTO runtime_checks(name,at,detail) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET at=excluded.at,detail=excluded.detail')
            ->execute(['cli',time(),json_encode($checks,JSON_THROW_ON_ERROR)]);
    }
    public static function web(\Closure $runtimeFactory,State $state):array
    {
        $result=['php_web'=>PHP_VERSION_ID>=80300?'ready':'requires_php83'];
        foreach(['pdo_mysql','pdo_sqlite','sodium','mbstring'] as $ext)$result['web_'.$ext]=extension_loaded($ext)?'ready':'missing';
        try{$distribution=Distribution::verify(dirname(__DIR__));$result['distribution']='verified';$result['source_commit']=$distribution['source_commit'];}
        catch(\Throwable){$result['distribution']='unverified_install_verified_zip';}
        $s=$state->db->query("SELECT at,detail FROM runtime_checks WHERE name='cli'");$cli=$s->fetch(\PDO::FETCH_ASSOC);
        $result['php_cli']=$cli&&$cli['at']>=time()-300&&!in_array(false,json_decode($cli['detail'],true)?:[false],true)?'recent_receipt_ready':'awaiting_permanent_service_cron';
        $result['worker']=$cli&&$cli['at']>=time()-300?'service_seen_recently_operations_still_private':'awaiting_permanent_service_cron';
        try{
            $runtime=$runtimeFactory();$runtime->target->overview();$runtime->target->exclusive(static fn()=>true);
            $result['database_scope']='single_schema_verified';
            $result['backup_binary']=is_executable($runtime->config['dump_binary']??'')?'available':'missing';
            $result['operations']=($runtime->config['operations_enabled']??false)===true?'enabled_by_private_configuration':'disabled';
        }catch(Problem $e){$result['database_scope']=in_array($e->reason,['database_busy','database_scoped_account_required'],true)?'blocked_check_scope_or_worker':'unavailable_check_private_configuration';}
        catch(\Throwable){$result['database_scope']='unavailable_check_private_configuration';}
        $result['backup_restore']='not_certified_by_diagnostics_requires_isolated_restore_drill';
        return $result;
    }
    public static function discardLegacyFiles(string $directory,string $actor):void
    {
        $base=$directory.'/setup';if(is_link($base))throw new Problem('private_setup_directory_required');
        $id=substr(hash('sha256',$actor),0,24);
        foreach(['enrollment-','confirmation-'] as $prefix){$path=$base.'/'.$prefix.$id.'.json';if(is_link($path))throw new Problem('private_setup_file_required');if(is_file($path)&&!unlink($path))throw new Problem('private_setup_cleanup_required');}
    }
}
