<?php

declare(strict_types=1);

use Illuminate\Validation\ValidationException;
use Nvl\Auth\Services\AuthUsers;
use Nvl\Auth\Tests\Fixtures\TestUser;

/** The native locale column holds twelve characters; every principal mutation path rejects longer tags before writing. */
it('accepts a twelve character locale and rejects a longer tag on every principal mutation path', function (): void {
    $actor = $this->user('actor@example.test');
    $users = app(AuthUsers::class);
    $tooLong = 'en-abcdefgh-ijklmnop';

    $created = $users->create($actor, ['name' => 'Bounded', 'email' => 'bounded@example.test', 'password' => 'SecurePassword123', 'locale' => 'en-abcd-efgh']);

    expect($created->locale)->toBe('en-abcd-efgh')
        ->and(fn () => $users->create($actor, ['name' => 'Oversized', 'email' => 'oversized@example.test', 'password' => 'SecurePassword123', 'locale' => $tooLong]))->toThrow(InvalidArgumentException::class)
        ->and(TestUser::query()->where('email', 'oversized@example.test')->exists())->toBeFalse()
        ->and(fn () => $users->update($actor, $created, ['locale' => $tooLong]))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $users->updateProfile($created, ['locale' => $tooLong]))->toThrow(ValidationException::class)
        ->and($created->fresh()->locale)->toBe('en-abcd-efgh');
});
