<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Nvl\Auth\Contracts\PasskeyCeremony;
use Nvl\Auth\Enums\OwnerAuthenticationPurpose;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\Passkey;
use Nvl\Auth\Models\TotpCredential;
use Nvl\Auth\Services\AuthPasskeys;
use Nvl\Auth\Services\EnrolledFactorAssurancePolicy;
use Nvl\Auth\Services\OwnerAuthenticationIntents;
use Nvl\Auth\Services\SecretHasher;
use Nvl\Auth\Tests\Fixtures\AuthOwnerScenario;
use Nvl\Auth\Tests\Fixtures\TestPasskeyCeremony;
use Nvl\Auth\ValueObjects\AuthenticationRequestContext;

it('binds and consumes one tenant intent once', function (): void {
    $scenario = new AuthOwnerScenario;
    $intents = app(OwnerAuthenticationIntents::class);
    $issued = $intents->issue(
        $scenario->a(),
        OwnerAuthenticationPurpose::SocialLogin,
        'server-flow-secret',
        provider: 'github',
    );

    expect(fn () => $intents->consume(
        $issued['nonce'],
        OwnerAuthenticationPurpose::SocialLogin,
        'wrong-flow',
        $scenario->a(),
        provider: 'github',
    ))->toThrow(AuthException::class)
        ->and(DB::table('nvl_auth_owner_authentication_intents')->where('id', $issued['id'])->value('consumed_at'))->toBeNull()
        ->and($intents->consume(
            $issued['nonce'],
            OwnerAuthenticationPurpose::SocialLogin,
            'server-flow-secret',
            $scenario->a(),
            provider: 'github',
        )->scopeKey())->toBe($scenario->a()->scopeKey())
        ->and(fn () => $intents->consume(
            $issued['nonce'],
            OwnerAuthenticationPurpose::SocialLogin,
            'server-flow-secret',
            $scenario->a(),
            provider: 'github',
        ))->toThrow(AuthException::class);
});

it('keeps same-browser concurrent flows independent', function (): void {
    $scenario = new AuthOwnerScenario;
    $intents = app(OwnerAuthenticationIntents::class);
    $a = $intents->issue($scenario->a(), OwnerAuthenticationPurpose::Login, 'flow-a', returnPath: '/a');
    $b = $intents->issue($scenario->b(), OwnerAuthenticationPurpose::Login, 'flow-b', returnPath: '/b');

    expect($intents->consume($b['nonce'], OwnerAuthenticationPurpose::Login, 'flow-b', $scenario->b())->scopeKey())
        ->toBe($scenario->b()->scopeKey())
        ->and($intents->consume($a['nonce'], OwnerAuthenticationPurpose::Login, 'flow-a', $scenario->a())->scopeKey())
        ->toBe($scenario->a()->scopeKey());
});

it('retains central enrolled MFA requirements under either ambient owner scope', function (): void {
    $scenario = new AuthOwnerScenario;
    $user = $this->user();
    TotpCredential::factory()->forSubject($user)->create(['subject_type' => $user->getMorphClass()]);
    config(['nvl-auth.features.totp.enabled' => false]);
    $policy = app(EnrolledFactorAssurancePolicy::class);
    expect($scenario->run($scenario->a(), fn () => $policy->requiresSecondFactor($user)))->toBeTrue()
        ->and($scenario->run($scenario->b(), fn () => $policy->requiresSecondFactor($user)))->toBeTrue();
});

it('starts and completes an owner-bound passkey ceremony from an unresolved context', function (): void {
    config()->set('nvl-auth.features.passkeys.enabled', true);
    $this->app->singleton(PasskeyCeremony::class, TestPasskeyCeremony::class);
    $scenario = new AuthOwnerScenario;
    $user = $this->user();
    Passkey::factory()->forSubject($user)->create(['subject_type' => $user->getMorphClass(), 'credential_id' => 'owner-credential', 'credential_id_hash' => app(SecretHasher::class)->hash('passkey-credential', 'owner-credential'), 'signature_counter' => 1]);
    $binding = app('session.store')->getId();
    $passkeys = app(AuthPasskeys::class);

    $options = $passkeys->beginAuthentication($user, $scenario->a(), $binding, new AuthenticationRequestContext(guardName: 'web', sessionBinding: $binding));

    expect(fn () => $passkeys->finishAuthentication(['ceremonyId' => $options->ceremonyId, 'response' => ['valid' => true, 'credential_id' => 'owner-credential', 'signature_counter' => 2]], $scenario->a(), 'another-browser'))
        ->toThrow(AuthException::class, 'binding');

    $completed = $passkeys->finishAuthentication(['ceremonyId' => $options->ceremonyId, 'response' => ['valid' => true, 'credential_id' => 'owner-credential', 'signature_counter' => 2]], $scenario->a(), $binding);

    expect($completed['subject']->identifier)->toBe((string) $user->getKey())
        ->and($completed['requestContext']->requestedOwner?->scopeKey())->toBe($scenario->a()->scopeKey())
        ->and($completed['requestContext']->ownerProvider)->toBe('passkey')
        ->and($completed['requestContext']->ownerSessionBinding)->toBe($binding)
        ->and($completed['requestContext']->ownerIntentNonce)->toBeString();
});
