<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Pagination\LengthAwarePaginator;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Nvl\Auth\Contracts\MembershipPrincipalResolver;
use Nvl\Auth\Enums\AuthFeature;
use Nvl\Auth\Enums\AuthIdentityOperation;
use Nvl\Auth\Enums\FeatureOperation;
use Nvl\Auth\Enums\MembershipStatus;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\Membership;
use Nvl\Auth\Models\OwnerMembership;
use Nvl\Auth\Models\OwnerMembershipLock;
use Nvl\Auth\Support\LiteralSearch;
use Nvl\Auth\Support\ModelKey;
use Nvl\Auth\ValueObjects\SubjectReference;
use Nvl\Auth\ValueObjects\SystemMutationContext;

/**
 * Owns the transactional polymorphic membership lifecycle and permanent last-owner lock.
 *
 * @api
 */
final readonly class AuthMemberships
{
    /** Create the polymorphic owner membership lifecycle service. */
    public function __construct(
        private AuthModelRegistry $models,
        private ManagementAuthorizer $management,
        private AuthConfiguration $configuration,
        private AuthOperationBoundary $operations,
        private FeatureGate $features,
        private MutationAuthorizer $authorization,
        private MembershipPrincipalResolver $principals,
        private OwnerMembershipAssignments $assignments,
        private AuthCommittedAudit $audits,
    ) {}

    /** Explicitly provision an owner administrator for the given owner model; authentication never calls this method. */
    public function provision(Model $owner, SystemMutationContext $authority, SubjectReference $subject): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Enroll);
        $identity = $this->ownerIdentity($owner);
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.enroll');
        $class = $this->models->ownerMembershipClass();

        return (new $class)->getConnection()->transaction(function () use ($owner, $identity, $class, $subject, $authority, $actor): OwnerMembership {
            $this->lock($owner, true);
            $this->principals->resolve($subject, true);
            $membership = $this->query($owner)
                ->where('subject_type', $subject->type)
                ->where('subject_id', $subject->identifier)
                ->lockForUpdate()
                ->first();
            if (! $membership instanceof OwnerMembership) {
                $membership = new $class;
                $membership->fill([
                    'owner_type' => $identity['owner_type'],
                    'owner_id' => $identity['owner_id'],
                    'subject_type' => $subject->type,
                    'subject_id' => $subject->identifier,
                ]);
            }
            $membership->forceFill([
                'status' => MembershipStatus::Active,
                'is_owner' => true,
                'revision' => $membership->exists ? $membership->revision + 1 : 1,
            ])->save();
            $this->audits->record(
                $membership->getConnection(),
                'membership.owner_provisioned',
                subject: $subject,
                actor: $actor,
                metadata: [
                    ...$this->authorization->metadata($authority),
                    'owner_type' => $identity['owner_type'],
                    'owner_id' => $identity['owner_id'],
                ],
            );

            return $membership->refresh();
        }, 3);
    }

    /**
     * Enroll a principal under explicit management authorization and an existing owner lock.
     *
     * Granting access, or replacing a retained member's access, additionally requires access management authority.
     *
     * @param  list<string>  $roles
     * @param  list<string>  $permissions
     */
    public function enroll(Model $owner, Authenticatable|SystemMutationContext $authority, SubjectReference $subject, array $roles = [], array $permissions = []): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Enroll);
        $identity = $this->ownerIdentity($owner);
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.enroll');
        $class = $this->models->ownerMembershipClass();

        return (new $class)->getConnection()->transaction(function () use ($owner, $identity, $class, $subject, $roles, $permissions, $authority, $actor): OwnerMembership {
            $this->lock($owner);
            $principal = $this->principals->resolve($subject, true);
            $membership = $this->query($owner)
                ->where('subject_type', $subject->type)
                ->where('subject_id', $subject->identifier)
                ->lockForUpdate()
                ->first();
            if (! $membership instanceof OwnerMembership) {
                $membership = new $class;
                $membership->fill([
                    'owner_type' => $identity['owner_type'],
                    'owner_id' => $identity['owner_id'],
                    'subject_type' => $subject->type,
                    'subject_id' => $subject->identifier,
                ]);
            }
            if ($roles !== [] || $permissions !== [] || ($membership->exists && $membership->status !== MembershipStatus::Revoked)) {
                $this->authorization->authorize($authority, 'nvl.auth.memberships.manageAccess', $membership);
            }
            if (! $membership->exists || $membership->status === MembershipStatus::Revoked) {
                $membership->forceFill([
                    'status' => MembershipStatus::Active,
                    'is_owner' => false,
                    'revision' => $membership->exists ? $membership->revision + 1 : 1,
                ])->save();
            }
            $this->assignments->sync($principal, $roles, $permissions, $owner);
            $this->audits->record(
                $membership->getConnection(),
                'membership.enrolled',
                subject: $subject,
                actor: $actor,
                metadata: [
                    ...$this->authorization->metadata($authority),
                    'owner_type' => $identity['owner_type'],
                    'owner_id' => $identity['owner_id'],
                ],
            );

            return $membership->refresh();
        }, 3);
    }

    /**
     * Apply one optimistic status transition without removing an owner's last active administrator.
     *
     * Revocation also ends owner administration, so later reactivation never restores it.
     */
    public function setStatus(Model $owner, Authenticatable|SystemMutationContext $authority, Membership|string $membership, MembershipStatus $status, int $expectedRevision): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Update);
        $identity = $this->ownerIdentity($owner);
        $candidate = $this->record($owner, $membership);
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.update', $candidate);

        return $candidate->getConnection()->transaction(function () use ($owner, $identity, $candidate, $status, $expectedRevision, $authority, $actor): OwnerMembership {
            $this->lock($owner);
            $target = $this->record($owner, $candidate, true);
            if ($target->revision !== $expectedRevision) {
                throw new AuthException('membership_revision_conflict', 'The membership revision is stale.', 409);
            }
            if ($target->is_owner
                && $target->status === MembershipStatus::Active
                && $status !== MembershipStatus::Active
                && $this->query($owner)->where('status', 'active')->where('is_owner', true)->orderBy('id')->limit(2)->lockForUpdate()->get(['id'])->get(1) === null) {
                throw new AuthException('membership_last_owner', 'The last active owner cannot be removed.', 409);
            }
            if ($status === MembershipStatus::Revoked) {
                $principal = $this->principals->resolve(new SubjectReference($target->subject_type, $target->subject_id), true);
                $this->assignments->sync($principal, [], [], $owner);
            }
            if ($target->status !== $status) {
                $target->forceFill([
                    'status' => $status,
                    'is_owner' => $target->is_owner && $status !== MembershipStatus::Revoked,
                    'revision' => $target->revision + 1,
                ])->save();
            }
            $this->audits->record(
                $target->getConnection(),
                'membership.'.$status->value,
                subject: new SubjectReference($target->subject_type, $target->subject_id),
                actor: $actor,
                metadata: [
                    ...$this->authorization->metadata($authority),
                    'owner_type' => $identity['owner_type'],
                    'owner_id' => $identity['owner_id'],
                ],
            );

            return $target->refresh();
        }, 3);
    }

    /** Move administration between two active memberships of the same owner. */
    public function transfer(Model $owner, Authenticatable|SystemMutationContext $authority, Membership|string $membership, string $recipientId, int $expectedRevision): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Update);
        $identity = $this->ownerIdentity($owner);
        $candidate = $this->record($owner, $membership);
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.transferOwnership', $candidate);

        return $candidate->getConnection()->transaction(function () use ($owner, $identity, $candidate, $recipientId, $expectedRevision, $authority, $actor): OwnerMembership {
            $this->lock($owner);
            $source = $this->record($owner, $candidate, true);
            $recipient = $this->record($owner, $recipientId, true);
            if ($source->revision !== $expectedRevision) {
                throw new AuthException('membership_revision_conflict', 'The membership revision is stale.', 409);
            }
            if (! $source->is_owner || $source->status !== MembershipStatus::Active || $recipient->status !== MembershipStatus::Active || $source->is($recipient)) {
                throw new AuthException('membership_ownership_invalid', 'Membership administration cannot be transferred.', 422);
            }
            $this->principals->resolve(new SubjectReference($recipient->subject_type, $recipient->subject_id), true);
            $recipient->forceFill(['is_owner' => true, 'revision' => $recipient->revision + 1])->save();
            $source->forceFill(['is_owner' => false, 'revision' => $source->revision + 1])->save();
            $this->audits->record(
                $source->getConnection(),
                'membership.ownership_transferred',
                subject: new SubjectReference($source->subject_type, $source->subject_id),
                actor: $actor,
                metadata: [
                    ...$this->authorization->metadata($authority),
                    'owner_type' => $identity['owner_type'],
                    'owner_id' => $identity['owner_id'],
                    'recipient_membership_id' => $recipient->id,
                ],
            );

            return $source->refresh();
        }, 3);
    }

    /** Protect all last-owner responsibilities during a principal disable or delete mutation. */
    public function assertPrincipalCanBeDisabled(SubjectReference $subject): void
    {
        if (config('nvl-auth.features.memberships.enabled') !== true) {
            return;
        }
        $class = $this->models->ownerMembershipClass();
        $model = new $class;
        $connection = $model->getConnection();
        if ($connection->transactionLevel() < 1) {
            throw AuthException::invalidConfiguration('Global membership containment must share the principal source transaction.');
        }
        $ownerRows = $connection->table($model->getTable())
            ->useWritePdo()
            ->where('subject_type', $subject->type)
            ->where('subject_id', $subject->identifier)
            ->where('status', 'active')
            ->where('is_owner', true)
            ->orderBy('owner_type')
            ->orderBy('owner_id')
            ->get();
        foreach ($ownerRows as $row) {
            $lock = new OwnerMembershipLock;
            if ($lock->getConnection() !== $connection
                || $connection->table($lock->getTable())
                    ->where('owner_type', $row->owner_type)
                    ->where('owner_id', $row->owner_id)
                    ->lockForUpdate()
                    ->first() === null) {
                throw AuthException::invalidConfiguration('The owner membership serialization row is unavailable.');
            }
            $active = $connection->table($model->getTable())
                ->where('owner_type', $row->owner_type)
                ->where('owner_id', $row->owner_id)
                ->where('status', 'active')
                ->where('is_owner', true)
                ->orderBy('id')
                ->limit(2)
                ->lockForUpdate()
                ->get(['id']);
            if ($active->count() < 2) {
                throw new AuthException('membership_last_owner', 'The principal retains last-owner responsibility.', 409);
            }
        }
    }

    /** Serialize every membership mutation on one retained, unique source row for the owner. */
    public function lock(Model $owner, bool $prepare = false): void
    {
        $identity = $this->ownerIdentity($owner);
        $model = new OwnerMembershipLock;
        $membership = new ($this->models->ownerMembershipClass())();
        if ($model->getConnection() !== $membership->getConnection() || $model->getConnection()->transactionLevel() < 1) {
            throw AuthException::invalidConfiguration('Membership serialization requires its owning source transaction.');
        }
        if ($prepare) {
            $model->getConnection()->table($model->getTable())->insertOrIgnore([
                'id' => (string) Str::uuid(),
                'owner_type' => $identity['owner_type'],
                'owner_id' => $identity['owner_id'],
                'created_at' => now(),
                'updated_at' => now(),
            ]);
        }
        $lock = OwnerMembershipLock::query()
            ->where('owner_type', $identity['owner_type'])
            ->where('owner_id', $identity['owner_id'])
            ->lockForUpdate()
            ->first();
        if (! $lock instanceof OwnerMembershipLock) {
            throw AuthException::invalidConfiguration('The owner membership lock has not been provisioned.');
        }
    }

    /** Return an authorized membership model belonging to the specified owner. */
    public function find(Model $owner, Authenticatable $actor, Membership|string $membership): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $record = $this->record($owner, $membership);
        $this->management->authorize($actor, 'nvl.auth.memberships.view', $record);

        return $record;
    }

    /**
     * Return all memberships for the specified owner, optionally filtered by status.
     *
     * @return Collection<int, OwnerMembership>
     */
    public function list(Model $owner, Authenticatable $actor, ?MembershipStatus $status = null): Collection
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $this->management->authorize($actor, 'nvl.auth.memberships.viewAny');
        $query = $this->query($owner);
        if ($status instanceof MembershipStatus) {
            $query->where('status', $status->value);
        }

        return $query->orderBy('created_at')->orderBy('id')->get();
    }

    /**
     * Return a paginated membership inventory for the specified owner.
     *
     * Without an explicit page size, the configured memberships per_page applies; either is
     * bounded to 1..maximum_per_page.
     *
     * @return LengthAwarePaginator<int, OwnerMembership>
     */
    public function paginate(Model $owner, Authenticatable $actor, ?string $search = null, ?int $perPage = null): LengthAwarePaginator
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $this->management->authorize($actor, 'nvl.auth.memberships.viewAny');
        if ($search !== null && mb_strlen($search) > 191) {
            throw new AuthException('invalid_membership_filter', 'Membership search is too long.', 422);
        }
        $query = $this->query($owner);
        if ($search !== null && trim($search) !== '') {
            LiteralSearch::contains($query, ['subject_id', 'subject_type'], trim($search));
        }

        $perPage ??= $this->configuration->positiveInteger('features.memberships.settings.per_page', 25);

        return $query->orderBy('created_at')->orderBy('id')->paginate(max(1, min($perPage, $this->configuration->positiveInteger('features.memberships.settings.maximum_per_page', 100))));
    }

    /** Revoke only after the owning status transition rechecks last-owner containment. */
    public function revoke(Model $owner, Authenticatable|SystemMutationContext $authority, Membership|string $membership, int $expectedRevision): OwnerMembership
    {
        return $this->setStatus($owner, $authority, $membership, MembershipStatus::Revoked, $expectedRevision);
    }

    /**
     * Discover only the explicitly supplied principal's active memberships across owners.
     *
     * @return Collection<int, OwnerMembership>
     */
    public function activeForSubject(Authenticatable $subject): Collection
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $this->operations->central(AuthIdentityOperation::MembershipDiscovery, $subject);
        $reference = SubjectReference::fromAuthenticatable($subject);
        $class = $this->models->ownerMembershipClass();

        return $class::query()
            ->useWritePdo()
            ->where('subject_type', $reference->type)
            ->where('subject_id', $reference->identifier)
            ->where('status', MembershipStatus::Active->value)
            ->orderBy('owner_type')
            ->orderBy('owner_id')
            ->orderBy('id')
            ->get();
    }

    /** Reload through the exact configured class and polymorphic owner predicate. */
    private function record(Model $owner, Membership|string $membership, bool $lock = false): OwnerMembership
    {
        $id = $membership instanceof Membership ? $membership->getKey() : $membership;

        return ModelKey::where($this->query($owner), $id)
            ->when($lock, static fn (Builder $query) => $query->lockForUpdate())
            ->first() ?? throw new AuthException('membership_unavailable', 'The membership is unavailable for this owner.', 404);
    }

    /** @return Builder<OwnerMembership> */
    private function query(Model $owner): Builder
    {
        $identity = $this->ownerIdentity($owner);
        $class = $this->models->ownerMembershipClass();

        return $class::query()
            ->where('owner_type', $identity['owner_type'])
            ->where('owner_id', $identity['owner_id']);
    }

    /**
     * Extract a validated polymorphic owner morph identity from a persisted model.
     *
     * @return array{owner_type: string, owner_id: string}
     */
    private function ownerIdentity(Model $owner): array
    {
        $key = $owner->getKey();
        if (! $owner->exists || (! is_string($key) && ! is_int($key)) || trim((string) $key) === '') {
            throw new AuthException('membership_owner_invalid', 'A persisted owner model with a scalar key is required.', 422);
        }

        return [
            'owner_type' => $owner->getMorphClass(),
            'owner_id' => (string) $key,
        ];
    }
}
