<?php
declare(strict_types=1);
require dirname(__DIR__).'/vendor/autoload.php';
use TitoLabs\DbManager\{SetupApi,SetupWizard,SetupGrant,SetupDiagnostics,State,SecondFactor,TechnicalAccess,Problem};
use Slim\Factory\AppFactory;
use Slim\Psr7\Factory\ServerRequestFactory;
use OTPHP\TOTP;
$checks=0;$roots=[];
function ok(bool $value,string $message):void {global $checks;if(!$value)throw new RuntimeException($message);$checks++;}
function fixtureSetup(string $operation='enroll'):array {
 global $roots;
 $root=sys_get_temp_dir().'/dbm-wizard-'.bin2hex(random_bytes(8));$roots[]=$root;mkdir($root,0700);mkdir($root.'/public',0700);$_SERVER['DOCUMENT_ROOT']=$root.'/public';
 $store=new State($root.'/state');$factor=new SecondFactor($store,random_bytes(32));$token='dbm_'.bin2hex(random_bytes(32));$grantToken=bin2hex(random_bytes(32));
 $grant=['id'=>bin2hex(random_bytes(16)),'actor'=>'tech:operator','operation'=>$operation,'token_sha256'=>hash('sha256',$grantToken),'issued_at'=>time(),'expires_at'=>time()+900];
 $file=$root.'/grant.json';file_put_contents($file,json_encode($grant));chmod($file,0600);
 $access=new TechnicalAccess(['tech:operator'=>['token_sha256'=>hash('sha256',$token),'active'=>true,'expires_at'=>time()+3600]]);
 $factory=static function()use($store,$factor,$root,$file,$access){
  $grant=SetupGrant::load($file,$root.'/public');
  return ['state_dir'=>$root.'/state','access'=>$access,'wizard'=>new SetupWizard($store,$factor,$grant,static fn()=>['synthetic'=>'ready'],static fn($actor)=>SetupDiagnostics::discardLegacyFiles($root.'/state',$actor))];
 };
 $app=AppFactory::create();(new SetupApi($factory,'https://example.invalid'))->register($app);
 return compact('root','store','factor','token','grantToken','grant','file','access','factory','app')+['cookie'=>'','csrf'=>''];
}
function sendSetup(array &$e,string $action,array $body=[],array $overrides=[]):array {
 $factory=new ServerRequestFactory();$req=$factory->createServerRequest('POST','https://example.invalid/ops/db/setup/'.$action)->withHeader('Content-Type','application/json')->withHeader('Origin','https://example.invalid')->withHeader('Authorization','Bearer '.$e['token'])->withHeader('X-Setup-CSRF',$e['csrf'])->withCookieParams(['__Host-dbmanager_setup'=>$e['cookie']]);
 foreach($overrides as $key=>$value){if($key==='scheme')$req=$req->withUri($req->getUri()->withScheme($value));elseif($key==='cookie')$req=$req->withCookieParams(['__Host-dbmanager_setup'=>$value]);else $req=$req->withHeader($key,$value);}
 $req->getBody()->write(json_encode((object)$body));$response=$e['app']->handle($req);$data=json_decode((string)$response->getBody(),true);
 if(isset($data['csrf']))$e['csrf']=$data['csrf'];$header=$response->getHeaderLine('Set-Cookie');if(preg_match('/__Host-dbmanager_setup=([a-f0-9]{64})/',$header,$m))$e['cookie']=$m[1];
 return [$response->getStatusCode(),$data,$response];
}
function enter(array &$e):void {[$status,$data,$response]=sendSetup($e,'redeem',['token'=>$e['grantToken']]);ok($status===200&&$data['state']==='setup_authorized','Grant redeemed');ok(!str_contains((string)$response->getBody(),$e['grantToken'])&&!str_contains((string)$response->getBody(),$e['token']),'No credentials in response');ok(str_contains($response->getHeaderLine('Set-Cookie'),'Secure; HttpOnly; SameSite=Strict'),'Hardened cookie');}
try {
 $e=fixtureSetup();
 foreach([['Authorization'=>'Bearer pos-session-token'],['Origin'=>'https://other.invalid'],['Origin'=>'null'],['Origin'=>''],['scheme'=>'http'],['Content-Type'=>'text/plain']] as $bad){[$status]=sendSetup($e,'redeem',['token'=>$e['grantToken']],$bad);ok($status>=400,'Unauthorized bootstrap rejected');}
 ok((int)$e['store']->db->query('SELECT COUNT(*) FROM setup_sessions')->fetchColumn()===0,'No unauthorized bootstrap session');
 enter($e);[$status,$data]=sendSetup($e,'redeem',['token'=>$e['grantToken']]);ok($status===403&&$data['error']==='setup_grant_already_used','Grant single-use');
 [$status,$data,$response]=sendSetup($e,'status');ok($status===200&&$data['factor_enabled']===false,'Status diagnostic without factor');ok($data['diagnostics']===['synthetic'=>'ready'],'Lazy sanitized diagnostics');ok(str_contains($response->getHeaderLine('Cache-Control'),'no-store')&&str_contains($response->getHeaderLine('Content-Security-Policy'),'frame-ancestors'),'No cache/frames');
 [$status]=sendSetup($e,'begin',[],['X-Setup-CSRF'=>'bad']);ok($status===403,'CSRF required');
 $oldCsrf=$e['csrf'];[$status,$data]=sendSetup($e,'begin');ok($status===200&&$data['state']==='enrollment_ready','Immediate enrollment');$secret=$data['manual_secret'];ok(preg_match('/^[A-Z2-7]{32}$/D',$secret)===1,'160-bit Base32 manual secret');parse_str(parse_url($data['uri'],PHP_URL_QUERY),$uri);ok($uri['secret']===$secret,'QR URI uses exact manual secret');
 ok(!str_contains($e['store']->db->query('SELECT pending_box FROM setup_sessions')->fetchColumn(),$secret),'Candidate encrypted at rest');
 [$status,$data]=sendSetup($e,'begin',[],['X-Setup-CSRF'=>$oldCsrf]);ok($status===403&&$data['error']==='setup_csrf_or_replay','Mutation replay rejected');
 [$status,$data]=sendSetup($e,'status');ok(!isset($data['uri'],$data['manual_secret']),'Status never re-exports seed');
 [$status]=sendSetup($e,'confirm',['code'=>'wrong']);ok($status===403,'Incorrect code rejected');
 [$status,$data]=sendSetup($e,'confirm',['code'=>TOTP::create($secret)->now()]);ok($status===200&&$data['state']==='factor_enabled','Immediate TOTP confirmation');
 $sameCode=TOTP::create($secret)->now();ok(!$e['store']->atomic(fn()=>$e['factor']->consume('tech:operator',$sameCode,time())),'Confirmation code cannot authorize migration again');
 [$status]=sendSetup($e,'confirm',['code'=>$sameCode]);ok($status===403,'Confirmation not replayable');
 [$status,$data,$response]=sendSetup($e,'finish');ok($status===200&&$data['state']==='setup_closed','Setup finished');ok(str_contains($response->getHeaderLine('Set-Cookie'),'Max-Age=0'),'Cookie removed');
 [$status]=sendSetup($e,'status');ok($status===403,'Session inaccessible after finish');[$status]=sendSetup($e,'redeem',['token'=>$e['grantToken']]);ok($status===403,'Grant remains burned after finish');
 ok($e['store']->db->query('SELECT pending_box FROM setup_sessions')->fetchColumn()===null,'Seed removed from session');
 $audit=json_encode($e['store']->db->query('SELECT * FROM audit')->fetchAll());foreach([$secret,$e['token'],$e['grantToken']] as $s)ok(!str_contains($audit,$s),'Audit no secret');

 $e=fixtureSetup('rotate');$old=$e['factor']->candidate('tech:operator');$e['store']->atomic(fn()=>$e['factor']->installCandidate('tech:operator',$old['box']));$oldBox=$old['box'];
 mkdir($e['root'].'/state/setup',0700);$id=substr(hash('sha256','tech:operator'),0,24);file_put_contents($e['root'].'/state/setup/enrollment-'.$id.'.json','synthetic-exposed-old-seed');
 enter($e);[$status]=sendSetup($e,'finish');ok($status===403,'Rotation cannot finish using old factor');
 [$status,$data]=sendSetup($e,'begin');$secret=$data['manual_secret'];ok(!file_exists($e['root'].'/state/setup/enrollment-'.$id.'.json'),'Old exposed enrollment file removed');ok($e['store']->db->query('SELECT box FROM factors')->fetchColumn()===$oldBox,'Old factor preserved until new confirmed');
 [$status]=sendSetup($e,'confirm',['code'=>TOTP::create($secret)->now()]);ok($status===200,'Rotation confirmation');$newBox=$e['store']->db->query('SELECT box FROM factors')->fetchColumn();ok($newBox!==$oldBox,'Factor version changes to invalidate prior approvals');
 [$status]=sendSetup($e,'finish');ok($status===200,'Rotation finished');

 $e=fixtureSetup();$old=$e['factor']->candidate('tech:operator');$e['store']->atomic(fn()=>$e['factor']->installCandidate('tech:operator',$old['box']));enter($e);[$status,$data]=sendSetup($e,'begin');ok($status===200&&$data['state']==='factor_already_enabled'&&!isset($data['manual_secret']),'Existing valid factor not reset by enroll grant');[$status]=sendSetup($e,'finish');ok($status===200,'Existing factor compatible');ok($e['store']->db->query('SELECT box FROM factors')->fetchColumn()===$old['box'],'Existing ciphertext unchanged');

 $e=fixtureSetup();for($i=0;$i<5;$i++){[$status]=sendSetup($e,'redeem',['token'=>str_repeat('a',64)]);ok($status===403,'Bad bootstrap rejected');}[$status]=sendSetup($e,'redeem',['token'=>$e['grantToken']]);ok($status===429,'Bootstrap rate limited');
 $e=fixtureSetup();enter($e);sendSetup($e,'begin');for($i=0;$i<5;$i++){[$status]=sendSetup($e,'confirm',['code'=>'invalid']);ok($status===403,'Failed OTP committed');}[$status]=sendSetup($e,'confirm',['code'=>'invalid']);ok($status===429,'OTP rate limit persisted');
 $e=fixtureSetup('rotate');enter($e);sendSetup($e,'begin');$e['store']->db->exec('UPDATE setup_sessions SET pending_expires_at=0');[$status,$data]=sendSetup($e,'confirm',['code'=>'123456']);ok($status===403&&$data['error']==='enrollment_expired_reauthorize','Candidate expires');ok($e['store']->db->query('SELECT pending_box FROM setup_sessions')->fetchColumn()===null,'Expired secret removed');
 $e=fixtureSetup();enter($e);$e['store']->db->exec('UPDATE setup_sessions SET expires_at=0');[$status]=sendSetup($e,'begin');ok($status===403,'Session expires');
 $e=fixtureSetup();$bad=$e['grant'];$bad['expires_at']=time()-1;file_put_contents($e['file'],json_encode($bad));[$status]=sendSetup($e,'redeem',['token'=>$e['grantToken']]);ok($status===403,'Expired grant rejected');
 $e=fixtureSetup();chmod($e['file'],0644);clearstatcache();[$status]=sendSetup($e,'redeem',['token'=>$e['grantToken']]);ok($status===403,'Public grant file permissions rejected');
 $e=fixtureSetup();enter($e);$h=fopen($e['root'].'/state/worker.lock','c+');flock($h,LOCK_EX);[$status]=sendSetup($e,'begin');ok($status===409,'Active worker blocks setup');flock($h,LOCK_UN);fclose($h);
 $e=fixtureSetup();enter($e);[$status]=sendSetup($e,'cancel');ok($status===200,'Cancel burns session');[$status]=sendSetup($e,'begin');ok($status===403,'Cancelled access inaccessible');
 echo "Setup wizard: $checks checks passed; synthetic state only.\n";
}finally{
 foreach($roots as $root){$it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);foreach($it as $f){$f->isDir()&&!$f->isLink()?rmdir($f->getPathname()):unlink($f->getPathname());}rmdir($root);}
}
