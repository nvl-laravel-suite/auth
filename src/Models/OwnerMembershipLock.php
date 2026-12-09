<?php

declare(strict_types=1);

namespace Nvl\Auth\Models;

use Nvl\Auth\Definitions\Tables\AuthTables;

/**
 * Retains one durable serialization row for an owner's complete membership lifetime.
 *
 * @internal
 *
 * @property string $owner_type
 * @property string $owner_id
 */
final class OwnerMembershipLock extends AuthModel
{
    protected $table = AuthTables::AuthMembershipLocks;

    protected $guarded = ['*'];
}
