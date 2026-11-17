<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Nvl\Auth\Contracts\AuthManagementAccess;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\AuthClient;
use Nvl\Auth\Models\User;
use Nvl\Auth\Services\AuthClients;
use Nvl\Auth\Services\AuthPermissions;
use Nvl\Auth\Services\AuthRoles;
use Nvl\Auth\Services\AuthUsers;
use Nvl\Auth\Tests\Fixtures\TestUser;

/** Deny every mutation whose stored target is protected; a caller's unsaved attributes must never change the decision. */
beforeEach(function (): void {
    config()->set('nvl-auth.features.clients.enabled', true);
    $this->app->singleton(AuthManagementAccess::class, static fn () => new class implements AuthManagementAccess
    {
        public function allows(Authenticatable $actor, string $ability, mixed $target = null): bool
        {
            if ($target instanceof User) {
                return $target->email !== 'protected@example.test';
            }
            if ($target instanceof AuthClient) {
                return $target->name !== 'Protected Portal';
            }

            return $target === null;
        }
    });
});

it('authorizes principal lifecycle mutations against the stored principal', function (): void {
    $actor = $this->user('actor@example.test');
    $protected = $this->user('protected@example.test');
    $users = app(AuthUsers::class);

    $dirty = fn (): User => tap(TestUser::query()->findOrFail($protected->getKey()), static fn (User $user) => $user->email = 'ordinary@example.test');

    expect(fn () => $users->setActive($actor, $dirty(), ['active' => false]))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => $users->setActive($actor, (string) $protected->getKey(), ['active' => false]))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => $users->delete($actor, $dirty()))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => $users->delete($actor, (string) $protected->getKey()))->toThrow(AuthException::class, 'not authorized')
        ->and($protected->fresh()->is_active)->toBeTrue()
        ->and($protected->fresh()->trashed())->toBeFalse();

    $protected->delete();

    expect(fn () => $users->restore($actor, (string) $protected->getKey()))->toThrow(AuthException::class, 'not authorized')
        ->and(TestUser::withTrashed()->findOrFail($protected->getKey())->trashed())->toBeTrue();
});

it('authorizes direct RBAC assignments against the stored principal', function (): void {
    $actor = $this->user('actor@example.test');
    $protected = $this->user('protected@example.test');
    app(AuthRoles::class)->create($actor, ['name' => 'manager']);
    app(AuthPermissions::class)->create($actor, ['name' => 'users.create']);
    $dirty = fn (): User => tap(TestUser::query()->findOrFail($protected->getKey()), static fn (User $user) => $user->email = 'ordinary@example.test');

    expect(fn () => app(AuthRoles::class)->syncUserRoles($actor, $dirty(), ['roles' => ['manager']]))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => app(AuthRoles::class)->syncUserRoles($actor, (string) $protected->getKey(), ['roles' => ['manager']]))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => app(AuthPermissions::class)->syncUserPermissions($actor, $dirty(), ['permissions' => ['users.create']]))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => app(AuthPermissions::class)->syncUserPermissions($actor, (string) $protected->getKey(), ['permissions' => ['users.create']]))->toThrow(AuthException::class, 'not authorized')
        ->and($protected->fresh()->hasRole('manager'))->toBeFalse()
        ->and($protected->fresh()->hasDirectPermission('users.create'))->toBeFalse();
});

it('authorizes client mutations against the stored client', function (): void {
    $actor = $this->user('actor@example.test');
    $client = AuthClient::query()->create(['name' => 'Protected Portal', 'surface' => 'web', 'base_url' => 'https://admin.example.test', 'return_paths' => ['/dashboard'], 'allowed_origins' => ['https://admin.example.test'], 'allowed_flows' => ['login'], 'is_active' => true]);
    $dirty = fn (): AuthClient => tap(AuthClient::query()->findOrFail($client->getKey()), static fn (AuthClient $model) => $model->name = 'Ordinary Portal');
    $clients = app(AuthClients::class);

    expect(fn () => $clients->setActive($actor, $dirty(), false))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => $clients->update($actor, $dirty(), ['name' => 'Ordinary Portal', 'surface' => 'web', 'baseUrl' => 'https://admin.example.test', 'returnPaths' => ['/dashboard'], 'allowedOrigins' => ['https://admin.example.test'], 'allowedFlows' => ['login']]))->toThrow(AuthException::class, 'not authorized')
        ->and(fn () => $clients->delete($actor, $dirty()))->toThrow(AuthException::class, 'not authorized')
        ->and($client->fresh()?->is_active)->toBeTrue()
        ->and($client->fresh()?->name)->toBe('Protected Portal');
});
