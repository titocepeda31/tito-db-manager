<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Psr\Http\Message\ServerRequestInterface as Request;
use Psr\Http\Message\ResponseInterface as Response;
use Slim\App;

/** Separate technical setup only; the trusted host must keep operations disabled. */
final class SetupApi
{
    public function __construct(private \Closure $context,private string $origin)
    {
        $p=parse_url($origin);
        if(!$p||($p['scheme']??'')!=='https'||empty($p['host'])||(isset($p['user'])||isset($p['pass']))
            ||isset($p['query'])||isset($p['fragment'])||isset($p['path']))throw new Problem('explicit_https_setup_origin_required',503);
    }
    private function headers(Response $response):Response
    {
        return $response->withHeader('Cache-Control','no-store, max-age=0')->withHeader('Pragma','no-cache')
            ->withHeader('X-Content-Type-Options','nosniff')->withHeader('Referrer-Policy','no-referrer')
            ->withHeader('X-Frame-Options','DENY')->withHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    }
    private function sameHost(Request $request):void
    {
        $uri=$request->getUri();
        if($uri->getScheme()!=='https'||strtolower($uri->getScheme().'://'.$uri->getAuthority())!==strtolower($this->origin))throw new Problem('https_setup_origin_required',403);
    }
    public function register(App $app,string $prefix='/ops/db/setup'):void
    {
        $app->get($prefix, function(Request $request,Response $response):Response{
            try{$this->sameHost($request);if($request->getQueryParams())throw new Problem('setup_query_not_allowed',400);
                $content=file_get_contents(dirname(__DIR__).'/web/setup.html');
                $response->getBody()->write(str_replace('SERVER_TIME_PLACEHOLDER',(string)time(),$content));
                return $this->headers($response)->withHeader('Content-Type','text/html; charset=utf-8');
            }catch(Problem){return $this->headers($response)->withStatus(403);}
        });
        $app->get($prefix.'/assets/{file}',function(Request $request,Response $response,array $args):Response{
            try{$this->sameHost($request);$files=['setup.js'=>'text/javascript','setup.css'=>'text/css','qr-generator.js'=>'text/javascript'];
                if(!isset($files[$args['file']])||$request->getQueryParams())throw new Problem('not_found',404);
                $response->getBody()->write((string)file_get_contents(dirname(__DIR__).'/web/'.$args['file']));
                return $this->headers($response)->withHeader('Content-Type',$files[$args['file']].'; charset=utf-8');
            }catch(Problem){return $this->headers($response)->withStatus(404);}
        });
        $app->post($prefix.'/{action}',function(Request $request,Response $response,array $args):Response{
            $locks=[];$status=200;$cookie=null;$closed=false;
            try{
                $this->sameHost($request);
                if($request->getHeaderLine('Origin')!==$this->origin)throw new Problem('setup_origin_required',403);
                if($request->getQueryParams())throw new Problem('setup_query_not_allowed',400);
                if(!in_array($args['action'],['redeem','status','begin','confirm','finish','cancel'],true))throw new Problem('setup_action_not_found',404);
                if(!preg_match('/^Bearer dbm_[a-f0-9]{64}$/D',$request->getHeaderLine('Authorization')))throw new Problem('technical_access_required',401);
                if(strtolower(trim(explode(';',$request->getHeaderLine('Content-Type'))[0]))!=='application/json')throw new Problem('json_required',415);
                $stream=$request->getBody();if($stream->isSeekable())$stream->rewind();$raw=$stream->read(4097);
                if(strlen($raw)>4096)throw new Problem('setup_body_too_large',413);
                try{$body=json_decode($raw,true,4,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new Problem('invalid_setup_json',400);}
                if(!is_array($body)||($body!==[]&&array_is_list($body)))throw new Problem('setup_object_required',400);
                $context=($this->context)();$actor=$context['access']->authenticate($request);
                if($actor===null)throw new Problem('technical_access_required',401);
                if(!$context['access']->canExecute($actor))throw new Problem('technical_scope_forbidden',403);
                foreach(['worker.lock','setup.lock'] as $file){
                    $path=$context['state_dir'].'/'.$file;if(is_link($path))throw new Problem('private_lock_required',503);
                    $h=fopen($path,'c+');if(!$h)throw new Problem('private_lock_required',503);$locks[]=$h;chmod($path,0600);
                    if(!flock($h,LOCK_EX|LOCK_NB))throw new Problem('worker_or_setup_busy',409);
                }
                if($args['action']==='redeem'){
                    if(array_keys($body)!==['token']||!is_string($body['token']))throw new Problem('unexpected_setup_fields',400);
                    $result=$context['wizard']->redeem($actor,$body['token']);$cookie=$result['cookie']??null;unset($result['cookie']);
                }else{
                    $result=$context['wizard']->action($actor,(string)($request->getCookieParams()['__Host-dbmanager_setup']??''),$request->getHeaderLine('X-Setup-CSRF'),$args['action'],$body);
                    $closed=($result['state']??'')==='setup_closed';
                }
                if(isset($result['error']))$status=$result['error']==='setup_rate_limited'?429:403;
            }catch(Problem $error){$status=$error->status;$result=['error'=>$error->reason];}
            catch(\Throwable){$status=503;$result=['error'=>'private_setup_unavailable'];}
            finally{foreach(array_reverse($locks) as $h){flock($h,LOCK_UN);fclose($h);}}
            $response=$this->headers($response)->withHeader('Content-Type','application/json; charset=utf-8');
            if($cookie!==null)$response=$response->withHeader('Set-Cookie','__Host-dbmanager_setup='.$cookie.'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='.max(0,($result['expires_at']??time())-time()));
            if($closed)$response=$response->withHeader('Set-Cookie','__Host-dbmanager_setup=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');
            $response->getBody()->write(json_encode($result,JSON_THROW_ON_ERROR));return $response->withStatus($status);
        });
    }
}
