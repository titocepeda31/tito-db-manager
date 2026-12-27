<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

interface Backup
{
    /** Must make and verify a fresh recoverable backup. Never trust an HTTP-supplied receipt. */
    public function create(string $target, string $migration): string;
}
