<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Database\Eloquent\Builder;
use Nvl\Auth\Models\Challenge;

/**
 * Provides canonical challenge persistence for credential and verification flows.
 *
 * @internal
 */
final readonly class AuthIdentityChallenges
{
    /** @return Builder<Challenge> */
    public function query(): Builder
    {
        return Challenge::query();
    }

    /**
     * Persist one credential challenge record.
     *
     * @param  array<string, mixed>  $attributes
     */
    public function create(array $attributes): Challenge
    {
        return Challenge::query()->create($attributes);
    }

    /** Persist challenge state changes. */
    public function save(Challenge $challenge): bool
    {
        return $challenge->save();
    }
}
