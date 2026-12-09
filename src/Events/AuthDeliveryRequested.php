<?php

declare(strict_types=1);

namespace Nvl\Auth\Events;

use Nvl\Auth\ValueObjects\AuthDeliveryRequest;
use Nvl\Support\Contracts\DomainEvent;

/**
 * Requests host delivery after the source commit.
 *
 * @api
 */
final readonly class AuthDeliveryRequested implements DomainEvent
{
    public function __construct(public AuthDeliveryRequest $request, public int $schemaVersion = 1) {}

    public function schemaVersion(): int
    {
        return $this->schemaVersion;
    }
}
