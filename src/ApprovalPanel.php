<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;
use Slim\App;
use Psr\Http\Message\ServerRequestInterface as Request;
use Psr\Http\Message\ResponseInterface as Response;

/** Static, same-origin human approval UI. No credential, SQL or state is rendered server-side. */
final class ApprovalPanel
{
    public function register(App $app, string $prefix):void
    {
        $app->get($prefix.'/approval',fn(Request $r,Response $s)=>$this->asset($r,$s,'approval.html','text/html; charset=utf-8'));
        $app->get($prefix.'/approval/assets/approval.js',fn(Request $r,Response $s)=>$this->asset($r,$s,'approval.js','text/javascript; charset=utf-8'));
        $app->get($prefix.'/approval/assets/approval.css',fn(Request $r,Response $s)=>$this->asset($r,$s,'approval.css','text/css; charset=utf-8'));
    }
    private function asset(Request $request,Response $response,string $file,string $type):Response
    {
        $response=$response->withHeader('Cache-Control','no-store')->withHeader('Pragma','no-cache')
            ->withHeader('X-Content-Type-Options','nosniff')->withHeader('Referrer-Policy','no-referrer')
            ->withHeader('X-Frame-Options','DENY')->withHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
        if($request->getUri()->getScheme()!=='https'||$request->getQueryParams())return $response->withStatus(403);
        $response->getBody()->write((string)file_get_contents(dirname(__DIR__).'/web/'.$file));
        return $response->withHeader('Content-Type',$type);
    }
}
