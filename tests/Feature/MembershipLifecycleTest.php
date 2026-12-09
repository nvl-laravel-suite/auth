<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphTo;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Nvl\Auth\Enums\MembershipStatus;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\AuthClient;
use Nvl\Auth\Models\OwnerMembership;
use Nvl\Auth\Models\OwnerMembershipLock;
use Nvl\Auth\Models\Permission;
use Nvl\Auth\Models\Role;
use Nvl\Auth\Services\AuthMemberships;
use Nvl\Auth\Services\AuthModelRegistry;
use Nvl\Auth\Services\AuthUsers;
use Nvl\Auth\Services\OwnerRbacRelations;
use Nvl\Auth\Tests\Fixtures\ConfiguredOwnerMembership;
use Nvl\Auth\ValueObjects\SubjectReference;
use Nvl\Auth\ValueObjects\SystemMutationContext;

it('provisions, enrolls, transfers, suspends, and revokes polymorphic memberships with optimistic revision and last-owner protection', function (): void {
    config()->set('nvl-auth.features.memberships.enabled', true);

    $vendor = AuthClient::factory()->create(['name' => 'Vendor Alpha']);
    $founder = $this->user('founder@example.test');
    $member = $this->user('member@example.test');
    $system = new SystemMutationContext('Provision vendor owner', 'vendor-provision-1');
    $memberships = app(AuthMemberships::class);

    $ownerMembership = $memberships->provision($vendor, $system, SubjectReference::fromAuthenticatable($founder));

    expect($ownerMembership->owner_type)->toBe($vendor->getMorphClass())
        ->and($ownerMembership->owner_id)->toBe($vendor->identifier())
        ->and($ownerMembership->subject_type)->toBe($founder->getMorphClass())
        ->and($ownerMembership->subject_id)->toBe($founder->id)
        ->and($ownerMembership->status)->toBe(MembershipStatus::Active)
        ->and($ownerMembership->is_owner)->toBeTrue()
        ->and($ownerMembership->revision)->toBe(1)
        ->and(OwnerMembershipLock::query()->where('owner_type', $vendor->getMorphClass())->where('owner_id', $vendor->identifier())->exists())->toBeTrue();

    expect(fn () => $memberships->setStatus($vendor, $founder, $ownerMembership, MembershipStatus::Suspended, 1))
        ->toThrow(AuthException::class, 'last active owner');
    expect(fn () => $memberships->revoke($vendor, $founder, $ownerMembership, 1))
        ->toThrow(AuthException::class, 'last active owner');

    Role::query()->create(['name' => 'vendor-editor', 'guard_name' => 'web']);
    Permission::query()->create(['name' => 'catalog.edit', 'guard_name' => 'web']);

    $enrolled = $memberships->enroll($vendor, $founder, SubjectReference::fromAuthenticatable($member), ['vendor-editor'], ['catalog.edit']);

    expect($enrolled->owner_id)->toBe($vendor->identifier())
        ->and($enrolled->is_owner)->toBeFalse()
        ->and($enrolled->status)->toBe(MembershipStatus::Active)
        ->and($enrolled->revision)->toBe(1)
        ->and($member->fresh()->hasRole('vendor-editor'))->toBeTrue()
        ->and($member->fresh()->hasDirectPermission('catalog.edit'))->toBeTrue();

    expect(fn () => $memberships->setStatus($vendor, $founder, $enrolled, MembershipStatus::Suspended, 99))
        ->toThrow(AuthException::class, 'stale');

    $suspended = $memberships->setStatus($vendor, $founder, $enrolled, MembershipStatus::Suspended, 1);
    expect($suspended->status)->toBe(MembershipStatus::Suspended)->and($suspended->revision)->toBe(2);

    $reactivated = $memberships->setStatus($vendor, $founder, $suspended, MembershipStatus::Active, 2);
    expect($reactivated->status)->toBe(MembershipStatus::Active)->and($reactivated->revision)->toBe(3);

    $transferred = $memberships->transfer($vendor, $founder, $ownerMembership, $reactivated->identifier(), 1);
    expect($transferred->is_owner)->toBeFalse()->and($transferred->revision)->toBe(2)
        ->and($reactivated->refresh()->is_owner)->toBeTrue()->and($reactivated->revision)->toBe(4);

    $revoked = $memberships->revoke($vendor, $member, $transferred, 2);
    expect($revoked->status)->toBe(MembershipStatus::Revoked)
        ->and($revoked->is_owner)->toBeFalse()
        ->and($revoked->revision)->toBe(3);

    expect($memberships->list($vendor, $member)->pluck('id')->all())->toHaveCount(2)
        ->and($memberships->list($vendor, $member, MembershipStatus::Active)->pluck('id')->all())->toBe([$reactivated->identifier()]);
});

it('isolates memberships cleanly across multiple polymorphic owners and discovers active memberships per subject', function (): void {
    config()->set('nvl-auth.features.memberships.enabled', true);

    $vendorA = AuthClient::factory()->create(['name' => 'Vendor A']);
    $vendorB = AuthClient::factory()->create(['name' => 'Vendor B']);
    $operator = $this->user('multi-vendor@example.test');
    $other = $this->user('other@example.test');
    $system = new SystemMutationContext('Provision multi-vendor', 'multi-vendor-1');
    $memberships = app(AuthMemberships::class);

    $membershipA = $memberships->provision($vendorA, $system, SubjectReference::fromAuthenticatable($operator));
    $membershipB = $memberships->provision($vendorB, $system, SubjectReference::fromAuthenticatable($operator));
    $otherInB = $memberships->enroll($vendorB, $operator, SubjectReference::fromAuthenticatable($other));

    expect($memberships->find($vendorA, $operator, $membershipA->identifier())->identifier())->toBe($membershipA->identifier())
        ->and(fn () => $memberships->find($vendorA, $operator, $membershipB->identifier()))->toThrow(AuthException::class, 'unavailable')
        ->and(fn () => $memberships->transfer($vendorA, $operator, $membershipA, $otherInB->identifier(), 1))->toThrow(AuthException::class, 'unavailable')
        ->and($memberships->paginate($vendorA, $operator)->total())->toBe(1)
        ->and($memberships->paginate($vendorB, $operator)->total())->toBe(2);

    $discovered = $memberships->activeForSubject($operator);
    expect($discovered->pluck('owner_id')->all())->toEqualCanonicalizing([$vendorA->identifier(), $vendorB->identifier()]);

    expect(fn () => app(AuthUsers::class)->setActive($other, $operator, ['active' => false]))
        ->toThrow(AuthException::class, 'last-owner');

    $memberships->provision($vendorA, $system, SubjectReference::fromAuthenticatable($other));
    $memberships->provision($vendorB, $system, SubjectReference::fromAuthenticatable($other));

    $disabled = app(AuthUsers::class)->setActive($other, $operator, ['active' => false]);
    expect($disabled->is_active)->toBeFalse();
});

it('supports configured membership subclasses and owner-filtered RBAC inverse relations', function (): void {
    config()->set('nvl-auth.features.memberships.enabled', true);
    config()->set('nvl-auth.features.memberships.models.membership', ConfiguredOwnerMembership::class);

    Schema::create('host_owner_memberships', function (Blueprint $table): void {
        $table->uuid('id')->primary();
        $table->string('owner_type', 160);
        $table->string('owner_id', 191);
        $table->string('subject_type', 160);
        $table->string('subject_id', 191);
        $table->string('status', 32)->default('active');
        $table->boolean('is_owner')->default(false);
        $table->unsignedBigInteger('revision')->default(1);
        $table->timestampsTz();
        $table->unique(['owner_type', 'owner_id', 'subject_type', 'subject_id']);
    });

    try {
        expect(app(AuthModelRegistry::class)->ownerMembershipClass())->toBe(ConfiguredOwnerMembership::class);

        $vendorA = AuthClient::factory()->create(['name' => 'Subclass Vendor A']);
        $vendorB = AuthClient::factory()->create(['name' => 'Subclass Vendor B']);
        $alice = $this->user('alice-sub@example.test');
        $bob = $this->user('bob-sub@example.test');
        $system = new SystemMutationContext('Provision subclass', 'subclass-1');
        $memberships = app(AuthMemberships::class);

        $created = $memberships->provision($vendorA, $system, SubjectReference::fromAuthenticatable($alice));
        $memberships->provision($vendorB, $system, SubjectReference::fromAuthenticatable($bob));

        expect($created)->toBeInstanceOf(ConfiguredOwnerMembership::class)
            ->and($created->owner())->toBeInstanceOf(MorphTo::class);

        $role = Role::query()->create(['name' => 'store-manager', 'guard_name' => 'web']);
        $alice->assignRole($role);
        $bob->assignRole($role);

        $vendorAManagers = app(OwnerRbacRelations::class)->users($role, 'role', $vendorA)->get();
        $vendorBManagers = app(OwnerRbacRelations::class)->users($role, 'role', $vendorB)->get();

        expect($vendorAManagers->map(static fn (Model $user): string => (string) $user->getKey())->all())->toBe([$alice->id])
            ->and($vendorBManagers->map(static fn (Model $user): string => (string) $user->getKey())->all())->toBe([$bob->id]);

        $factoryMembership = OwnerMembership::factory()->forOwner($vendorA)->create([
            'subject_type' => $bob->getMorphClass(),
            'subject_id' => $bob->id,
        ]);
        expect($factoryMembership)->toBeInstanceOf(ConfiguredOwnerMembership::class)
            ->and($factoryMembership->owner_id)->toBe($vendorA->identifier());
    } finally {
        Schema::dropIfExists('host_owner_memberships');
    }
});
