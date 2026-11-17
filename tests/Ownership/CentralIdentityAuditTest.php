<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Nvl\Auth\Enums\RecentAuthenticationPurpose;
use Nvl\Auth\Events\AuthDeliveryRequested;
use Nvl\Auth\Models\AuthAudit;
use Nvl\Auth\Models\RecoveryCode;
use Nvl\Auth\Services\AuthEmailVerification;
use Nvl\Auth\Services\AuthReauthentication;
use Nvl\Auth\Services\AuthSecondFactor;
use Nvl\Auth\Tests\Fixtures\TestUser as User;
use Nvl\Auth\Tests\OwnerScopeTestCase;
use Nvl\Auth\ValueObjects\AuthenticationRequestContext;

uses(OwnerScopeTestCase::class);

/** Central identity operations emit their own audit actions from an unresolved native ownership context. */
function centralAuditUser(): User
{
    return User::query()->create(['name' => 'Central User', 'email' => 'central@example.test', 'password' => password_hash('correct-password', PASSWORD_BCRYPT, ['cost' => 4])]);
}

function centralRecentGrant(User $user, RecentAuthenticationPurpose $purpose): string
{
    return app(AuthReauthentication::class)->confirm($user, ['password' => 'correct-password'], $purpose, new AuthenticationRequestContext(guardName: 'web', sessionBinding: app('session.store')->getId()))->reveal();
}

it('verifies an email address and records its central audit', function (): void {
    config()->set('nvl-auth.features.email_verification.enabled', true);
    Event::fake([AuthDeliveryRequested::class]);
    $user = centralAuditUser();
    $service = app(AuthEmailVerification::class);
    $service->request($user);
    $token = Event::dispatched(AuthDeliveryRequested::class)->first()[0]->request->payload['token'];

    expect($service->verify($user, $token))->toBeTrue()
        ->and($user->fresh()->email_verified_at)->not->toBeNull()
        ->and(DB::table((new AuthAudit)->getTable())->where('action', 'email.verified')->value('owner_scope_key'))->toBe('central');
});

it('regenerates and revokes recovery codes and records their central audits', function (): void {
    config()->set('nvl-auth.features.recovery_codes.enabled', true);
    $user = centralAuditUser();
    $context = new AuthenticationRequestContext(guardName: 'web', sessionBinding: app('session.store')->getId());
    $factors = app(AuthSecondFactor::class);

    $generated = $factors->regenerateRecoveryCodes($user, grant: centralRecentGrant($user, RecentAuthenticationPurpose::RecoveryRegeneration), context: $context);

    expect($generated->codes)->not->toBeEmpty()
        ->and(RecoveryCode::query()->whereNull('revoked_at')->count())->toBe(count($generated->codes))
        ->and(DB::table((new AuthAudit)->getTable())->where('action', 'recovery_codes.regenerated')->value('owner_scope_key'))->toBe('central');

    expect($factors->revokeRecoveryCodes($user, grant: centralRecentGrant($user, RecentAuthenticationPurpose::RecoveryRegeneration), context: $context))->toBe(count($generated->codes))
        ->and(RecoveryCode::query()->whereNull('revoked_at')->count())->toBe(0)
        ->and(DB::table((new AuthAudit)->getTable())->where('action', 'recovery_codes.revoked')->value('owner_scope_key'))->toBe('central');
});
