<?php

declare(strict_types=1);

namespace Nvl\Auth\ValueObjects;

/**
 * Immutable event classification; carries no actor or queued execution authority.
 *
 * @api
 */
final readonly class AuthEventContext
{
    public function __construct(public string $scope = 'central') {}

    /** Classify a global identity operation without granting elevated authority. */
    public static function centralIdentity(): self
    {
        return new self('central');
    }
}
