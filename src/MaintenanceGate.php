<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Response;

/** Every HTTP request and non-HTTP writer on the host must cooperate with this gate. */
final class MaintenanceGate
{
    private mixed $exclusive = null;
    private string $flag;
    private string $lock;

    public function __construct(string $privateDirectory, private string $operationsPrefix)
    {
        // Reuse path protections and ensure directory exists, without storing state under public_html.
        new State($privateDirectory);
        $this->flag = $privateDirectory . '/maintenance.flag';
        $this->lock = $privateDirectory . '/requests.lock';
    }

    private function handle(): mixed
    {
        if (is_link($this->lock) || is_link($this->flag)) {
            throw new Problem('private_maintenance_gate_required', 503);
        }
        $handle = fopen($this->lock, 'c+');
        if (!$handle) {
            throw new Problem('maintenance_gate_unavailable', 503);
        }
        chmod($this->lock, 0600);
        return $handle;
    }

    public function set(bool $paused): bool
    {
        if (PHP_SAPI !== 'cli') {
            throw new Problem('local_maintenance_required', 403);
        }
        if ($paused) {
            if ($this->exclusive !== null) {
                return true;
            }
            $handle = $this->handle();
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                fclose($handle);
                return false; // Existing requests drain naturally; the worker can try next minute.
            }
            $old = umask(0077);
            try {
                if (file_put_contents($this->flag, 'paused', LOCK_EX) === false) {
                    flock($handle, LOCK_UN);
                    fclose($handle);
                    return false;
                }
            } finally { umask($old); }
            $this->exclusive = $handle;
            return true;
        }
        $handle = $this->exclusive ?? $this->handle();
        if ($this->exclusive === null && !flock($handle, LOCK_EX | LOCK_NB)) {
            fclose($handle);
            return false;
        }
        if (is_file($this->flag) && !unlink($this->flag)) {
            if ($this->exclusive === null) { fclose($handle); }
            return false;
        }
        flock($handle, LOCK_UN);
        fclose($handle);
        $this->exclusive = null;
        return true;
    }

    public function withShared(callable $work): mixed
    {
        $handle = $this->handle();
        try {
            if (!flock($handle, LOCK_SH | LOCK_NB) || is_file($this->flag)) {
                throw new Problem('database_under_maintenance', 503);
            }
            return $work();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    public function middleware(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        if ($path === $this->operationsPrefix || str_starts_with($path, $this->operationsPrefix . '/')) {
            // Authentication and the private owner allowlist remain mandatory in Api.
            return $handler->handle($request);
        }
        try {
            return $this->withShared(static fn() => $handler->handle($request));
        } catch (Problem $e) {
            if ($e->reason !== 'database_under_maintenance') {
                throw $e;
            }
            $response = new Response(503);
            $response->getBody()->write('{"error":"database_under_maintenance"}');
            return $response->withHeader('Content-Type','application/json')->withHeader('Cache-Control','no-store')->withHeader('Retry-After','60');
        }
    }
}
