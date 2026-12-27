<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

final class Problem extends \RuntimeException
{
    public function __construct(public readonly string $reason, public readonly int $status = 422)
    {
        parent::__construct($reason);
    }
}
