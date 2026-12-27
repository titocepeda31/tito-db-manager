<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

interface Target
{
    public function identity(): string;
    public function schemaHash(): string;
    public function overview(): array;
    public function tables(string $after): array;
    public function table(string $name): array;
    public function exclusive(callable $work): mixed;
    public function execute(string $sql): void;
}
