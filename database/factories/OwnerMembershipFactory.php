<?php

declare(strict_types=1);

namespace Nvl\Auth\Database\Factories;

use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use Nvl\Auth\Enums\MembershipStatus;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\OwnerMembership;
use Nvl\Auth\Models\User;
use Nvl\Support\Models\ConfiguredModelResolver;

/**
 * Creates polymorphic owner membership fixtures.
 *
 * @extends Factory<OwnerMembership>
 *
 * @api
 */
final class OwnerMembershipFactory extends Factory
{
    /** @var class-string<OwnerMembership> */
    protected $model = OwnerMembership::class;

    /**
     * Resolve the exact configured model for inherited consumer factories.
     *
     * @return class-string<OwnerMembership>
     */
    public function modelName(): string
    {
        $configured = config('nvl-auth.features.memberships.models.membership', OwnerMembership::class);
        if (! is_string($configured)) {
            throw AuthException::invalidConfiguration('Membership factories require a configured model class.');
        }

        return (new ConfiguredModelResolver)->resolve($configured, OwnerMembership::class);
    }

    /** @return array<model-property<OwnerMembership>, mixed> */
    public function definition(): array
    {
        return [
            'owner_type' => User::class,
            'owner_id' => static fn (): string => (string) Str::uuid(),
            'subject_type' => User::class,
            'subject_id' => User::factory(),
            'status' => MembershipStatus::Active,
            'is_owner' => false,
            'revision' => 1,
        ];
    }

    /** Bind the generated membership to an explicit persisted owner model. */
    public function forOwner(Model $owner): static
    {
        $key = $owner->getKey();
        if (! is_string($key) && ! is_int($key)) {
            throw AuthException::invalidConfiguration('Membership owner models require a scalar key.');
        }

        return $this->state([
            'owner_type' => $owner->getMorphClass(),
            'owner_id' => (string) $key,
        ]);
    }
}
