<?php

declare(strict_types=1);

namespace Nvl\Auth\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphTo;
use Nvl\Auth\Database\Factories\OwnerMembershipFactory;
use Nvl\Auth\Definitions\Tables\AuthTables;
use Nvl\Auth\Enums\MembershipStatus;
use Nvl\Auth\Exceptions\AuthException;

/**
 * One principal's optional membership in a polymorphic owner model.
 *
 * @property string $owner_type
 * @property string $owner_id
 * @property string $subject_type
 * @property string $subject_id
 * @property MembershipStatus $status
 * @property bool $is_owner
 * @property int $revision
 *
 * @api
 */
class OwnerMembership extends Membership
{
    /** @use HasFactory<OwnerMembershipFactory> */
    use HasFactory;

    protected $table = AuthTables::AuthMemberships;

    protected $fillable = ['owner_type', 'owner_id', 'subject_type', 'subject_id', 'status', 'is_owner', 'revision'];

    protected $attributes = ['status' => 'active', 'is_owner' => false, 'revision' => 1];

    /** Resolve membership storage independently of any compatibility base table. */
    public function getTable(): string
    {
        return $this->table ?? throw AuthException::invalidConfiguration('Owner membership storage requires an explicit table.');
    }

    /**
     * Resolve the polymorphic owner model that holds this membership.
     *
     * @return MorphTo<Model, $this>
     */
    public function owner(): MorphTo
    {
        return $this->morphTo();
    }

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['status' => MembershipStatus::class, 'is_owner' => 'boolean', 'revision' => 'integer'];
    }

    /**
     * Return the runtime membership fixture factory.
     *
     * @internal
     */
    protected static function newFactory(): OwnerMembershipFactory
    {
        return OwnerMembershipFactory::new();
    }
}
