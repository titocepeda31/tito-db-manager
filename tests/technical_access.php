<?php
declare(strict_types=1);
require __DIR__.'/../vendor/autoload.php';
use TitoLabs\DbManager\{TechnicalAccess,Problem,Runtime};
use Slim\Psr7\Factory\ServerRequestFactory;
$checks=0;
function expectTechnical(bool $ok):void {global $checks;if(!$ok)throw new RuntimeException('Technical access regression');$checks++;}
$token='dbm_'.str_repeat('a',64); // Synthetic, never provisioned.
$record=['token_sha256'=>hash('sha256',$token),'expires_at'=>time()+3600,'active'=>true];
$access=new TechnicalAccess(['tech:automation'=>$record]);
$request=(new ServerRequestFactory())->createServerRequest('GET','https://example.invalid/ops/db/database');
expectTechnical($access->authenticate($request->withHeader('Authorization','Bearer '.$token))==='tech:automation');
foreach(['','Bearer pos-session-token','Bearer '.str_repeat('b',64),'Bearer dbm_'.str_repeat('b',64)] as $header)expectTechnical($access->authenticate($request->withHeader('Authorization',$header)->withAttribute('actor','tech:automation'))===null);
expectTechnical($access->authenticate($request->withUri($request->getUri()->withScheme('http'))->withHeader('Authorization','Bearer '.$token))===null);
foreach([['active'=>false],['expires_at'=>time()-1]] as $override){$disabled=new TechnicalAccess(['tech:automation'=>array_replace($record,$override)]);expectTechnical(!$disabled->canExecute('tech:automation'));expectTechnical($disabled->authenticate($request->withHeader('Authorization','Bearer '.$token))===null);}
expectTechnical(!$access->canExecute('tito:1:1'));
expectTechnical(!$access->canExecute('tech:removed'));
foreach([[],['tito:1:1'=>$record],['tech:a'=>array_replace($record,['active'=>'true'])],['tech:a'=>array_replace($record,['expires_at'=>'123'])],['tech:a'=>$record,'tech:b'=>$record]] as $bad){try{new TechnicalAccess($bad);throw new RuntimeException('Invalid principal accepted');}catch(Problem){$checks++;}}
try{new Runtime(['environment'=>'production','authenticate'=>fn()=>'admin','allowed_actors'=>['admin']]);throw new RuntimeException('Legacy session fallback');}catch(Problem $e){expectTechnical($e->reason==='technical_principals_required');}
echo "Technical access: $checks checks passed; no POS connection or tables.\n";
