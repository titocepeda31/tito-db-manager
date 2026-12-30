<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\App;
use Throwable;

/** Trusted Runtime verifies technical credentials; private allowlist grants global authority. */
final class Api
{
    private \Closure $authenticate;
    private ?\Closure $authorize;
    private ?\Closure $operator;
    private ?\Closure $development;

    public function __construct(
        private Manager $manager,
        private Target $target,
        callable $authenticate,
        private array $allowedActors,
        ?callable $authorize = null,
        ?callable $operator = null,
        ?callable $development = null,
    ) {
        $this->authenticate = \Closure::fromCallable($authenticate);
        $this->authorize = $authorize === null ? null : \Closure::fromCallable($authorize);
        $this->operator = $operator === null ? null : \Closure::fromCallable($operator);
        $this->development = $development === null ? null : \Closure::fromCallable($development);
    }

    public function register(App $app, string $prefix = '/ops/db'): void
    {
        (new ApprovalPanel())->register($app, $prefix);
        $api = $this;
        $app->map(['GET', 'POST'], $prefix . '[/{tail:.*}]', static function (ServerRequestInterface $request, ResponseInterface $response, array $args) use ($api): ResponseInterface {
            try {
                if ($request->getUri()->getScheme() !== 'https') {
                    throw new Problem('https_required', 403);
                }
                if (!preg_match('/^Bearer [^\s]{16,512}$/D', $request->getHeaderLine('Authorization'))) {
                    throw new Problem('authenticated_session_required', 401);
                }
                $actor = ($api->authenticate)($request);
                if ($actor === null) {
                    throw new Problem('authenticated_session_required', 401);
                }
                if (!is_string($actor) || !in_array($actor, $api->allowedActors, true)) {
                    throw new Problem('system_owner_required', 403);
                }
                $method = $request->getMethod();
                $tail = $args['tail'] ?? '';
                if ($api->authorize !== null && !($api->authorize)($actor, $method, $tail)) {
                    throw new Problem('technical_scope_forbidden', 403);
                }
                // Direct trusted legacy composition (no scope callback) retains operator behavior.
                // Scoped composition without an explicit operator callback fails closed.
                $restricted = $api->operator !== null ? !($api->operator)($actor) : $api->authorize !== null;
                if ($restricted && ($tail==='migrations' && $method==='GET' || str_ends_with($tail,'/approve'))) {
                    throw new Problem('technical_scope_forbidden',403);
                }
                if ($request->getQueryParams()) {
                    $allowed = $method === 'GET' && $tail === 'tables' ? ['after'] : [];
                    if (array_diff(array_keys($request->getQueryParams()), $allowed)) {
                        throw new Problem('unexpected_query');
                    }
                }
                if ($method === 'GET' && $request->getBody()->getSize() > 0) {
                    throw new Problem('get_body_not_allowed');
                }
                $status = 200;
                if ($method === 'GET') {
                    $result = match (true) {
                        $tail === 'database' => $api->target->overview()+['approval'=>$api->manager->approvalRequirements()],
                        $tail === 'tables' => $api->target->tables($api->cursor($request->getQueryParams()['after'] ?? '')),
                        str_starts_with($tail, 'tables/') => $api->target->table(substr($tail, 7)),
                        $tail === 'migrations' => $api->manager->listing(),
                        (bool) preg_match('/^migrations\/[a-f0-9]{32}$/D', $tail) => $api->manager->detail(substr($tail, 11), $restricted ? $actor : null),
                        default => throw new Problem('route_not_found', 404),
                    };
                } else {
                    if (!str_starts_with(strtolower($request->getHeaderLine('Content-Type')), 'application/json')) {
                        throw new Problem('json_required', 415);
                    }
                    $stream = $request->getBody();
                    if ($stream->isSeekable()) {
                        $stream->rewind();
                    }
                    $raw = $stream->read(2097153);
                    if (strlen($raw) > 2097152) {
                        throw new Problem('upload_too_large', 413);
                    }
                    try {
                        $body = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
                    } catch (\JsonException) {
                        throw new Problem('invalid_json');
                    }
                    if (!is_array($body) || array_is_list($body) && $body !== []) {
                        throw new Problem('json_object_required');
                    }
                    if ($tail === 'migrations') {
                        $api->fields($body, ['filename', 'sql']);
                        $result = $api->manager->upload($actor, $body['filename'], $body['sql'], $restricted);
                        $status = 201;
                    } elseif (preg_match('/^migrations\/([a-f0-9]{32})\/approve-development$/D', $tail, $m)) {
                        if (!$restricted || $api->development===null || !($api->development)($actor)) {
                            throw new Problem('technical_scope_forbidden',403);
                        }
                        $api->fields($body, ['sha256','schema_sha256','confirm']);
                        if ($body['confirm']!=='APPLY') throw new Problem('explicit_confirmation_required');
                        $result=$api->manager->approveDevelopment($actor,$m[1],$body['sha256'],$body['schema_sha256']);
                        $status=202;
                    } elseif (preg_match('/^migrations\/([a-f0-9]{32})\/(approve|review)$/D', $tail, $m)) {
                        if ($m[2] === 'review') {
                            $api->fields($body, []);
                            $result = $api->manager->review($actor, $m[1], $restricted);
                        } else {
                            if(!array_key_exists('code',$body)&&!$api->manager->approvalRequirements()['require_totp'])$body['code']='';
                            $api->fields($body, ['sha256', 'schema_sha256', 'code', 'confirm']);
                            if ($body['confirm'] !== 'APPLY') {
                                throw new Problem('explicit_confirmation_required');
                            }
                            $result = $api->manager->approve($actor, $m[1], $body['sha256'], $body['schema_sha256'], $body['code']);
                            $status = 202;
                        }
                    } else {
                        throw new Problem('route_not_found', 404);
                    }
                }
                $response->getBody()->write(json_encode($result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE));
            } catch (Problem $e) {
                $status = $e->status;
                $response->getBody()->write(json_encode(['error' => $e->reason], JSON_THROW_ON_ERROR));
            } catch (Throwable) {
                $status = 503;
                $response->getBody()->write('{"error":"service_unavailable"}');
            }
            return $response->withStatus($status)->withHeader('Content-Type', 'application/json; charset=utf-8')
                ->withHeader('Cache-Control', 'no-store')->withHeader('Pragma', 'no-cache')
                ->withHeader('X-Content-Type-Options', 'nosniff');
        });
    }

    private function fields(array $body, array $required): void
    {
        if (array_diff(array_keys($body), $required) || array_diff($required, array_keys($body))) {
            throw new Problem('unexpected_or_missing_fields');
        }
        foreach ($required as $key) {
            if (!is_string($body[$key])) {
                throw new Problem('string_fields_required');
            }
        }
    }

    private function cursor(mixed $value): string
    {
        if (!is_string($value) || strlen($value) > 64) {
            throw new Problem('invalid_cursor');
        }
        return $value;
    }
}
