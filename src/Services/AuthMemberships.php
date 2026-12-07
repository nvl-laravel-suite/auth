<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Pagination\LengthAwarePaginator;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Laravel\Sanctum\PersonalAccessToken;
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
use Nvl\Support\Ownership\Contracts\OwnershipBoundary;
use Nvl\Support\Ownership\Contracts\OwnershipContext;
use Nvl\Support\Ownership\Contracts\OwnershipReadiness;
use Nvl\Support\Ownership\Exceptions\OwnershipViolation;
use Nvl\Support\Ownership\ValueObjects\OwnerReference;

/**
 * Owns the transactional native membership lifecycle and permanent last-owner lock.
 * This capability owns its source transaction so host and invitation workflows share one invariant.
 *
 * @api
 */
final readonly class AuthMemberships
{
    /** Create the owner membership lifecycle service. */
    public function __construct(private AuthModelRegistry $models, private ManagementAuthorizer $management, private AuthConfiguration $configuration, private AuthOperationBoundary $operations, private OwnershipReadiness $readiness, private OwnershipBoundary $boundary, private OwnershipContext $context, private FeatureGate $features, private MutationAuthorizer $authorization, private MembershipPrincipalResolver $principals, private OwnerMembershipAssignments $assignments, private AuthCommittedAudit $audits) {}

    /** Explicitly provision an existing principal; authentication never calls this method. */
    public function provision(SystemMutationContext $authority, SubjectReference $subject): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Enroll);
        $this->context->requireOwner();
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.enroll');
        $class = $this->models->ownerMembershipClass();

        return (new $class)->getConnection()->transaction(function () use ($class, $subject, $authority, $actor): OwnerMembership {
            $this->lock(true);
            $this->principals->resolve($subject, true);
            $membership = $this->query()->where('subject_type', $subject->type)->where('subject_id', $subject->identifier)->lockForUpdate()->first();
            if (! $membership instanceof OwnerMembership) {
                $membership = new $class;
                $membership->fill(['subject_type' => $subject->type, 'subject_id' => $subject->identifier]);
            }
            $membership->forceFill(['status' => MembershipStatus::Active, 'is_owner' => true, 'revision' => $membership->exists ? $membership->revision + 1 : 1])->save();
            $this->audits->record($membership->getConnection(), 'membership.owner_provisioned', subject: $subject, actor: $actor, metadata: $this->authorization->metadata($authority));

            return $membership->refresh();
        }, 3);
    }

    /** Enroll a principal only under explicit management authorization and an existing owner lock.
     * Granting access, or replacing a retained member's access, additionally requires access management authority.
     *
     * @param  list<string>  $roles
     * @param  list<string>  $permissions
     */
    public function enroll(Authenticatable|SystemMutationContext $authority, SubjectReference $subject, array $roles = [], array $permissions = []): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Enroll);
        $this->context->requireOwner();
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.enroll');
        $class = $this->models->ownerMembershipClass();

        return (new $class)->getConnection()->transaction(function () use ($class, $subject, $roles, $permissions, $authority, $actor): OwnerMembership {
            $this->lock();
            $principal = $this->principals->resolve($subject, true);
            $membership = $this->query()->where('subject_type', $subject->type)->where('subject_id', $subject->identifier)->lockForUpdate()->first();
            if (! $membership instanceof OwnerMembership) {
                $membership = new $class;
                $membership->fill(['subject_type' => $subject->type, 'subject_id' => $subject->identifier]);
            }
            if ($roles !== [] || $permissions !== [] || ($membership->exists && $membership->status !== MembershipStatus::Revoked)) {
                $this->authorization->authorize($authority, 'nvl.auth.memberships.manageAccess', $membership);
            }
            if (! $membership->exists || $membership->status === MembershipStatus::Revoked) {
                $membership->forceFill(['status' => MembershipStatus::Active, 'is_owner' => false, 'revision' => $membership->exists ? $membership->revision + 1 : 1])->save();
            }
            $this->assignments->sync($principal, $roles, $permissions);
            $this->audits->record($membership->getConnection(), 'membership.enrolled', subject: $subject, actor: $actor, metadata: $this->authorization->metadata($authority));

            return $membership->refresh();
        }, 3);
    }

    /** Apply one optimistic status transition without removing an owner's last active administrator.
     * Revocation also ends owner administration, so later reactivation never restores it.
     */
    public function setStatus(Authenticatable|SystemMutationContext $authority, Membership|string $membership, MembershipStatus $status, int $expectedRevision): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Update);
        $candidate = $this->record($membership);
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.update', $candidate);

        return $candidate->getConnection()->transaction(function () use ($candidate, $status, $expectedRevision, $authority, $actor): OwnerMembership {
            $this->lock();
            $target = $this->record($candidate, true);
            if ($target->revision !== $expectedRevision) {
                throw new AuthException('membership_revision_conflict', 'The membership revision is stale.', 409);
            }
            if ($target->is_owner && $target->status === MembershipStatus::Active && $status !== MembershipStatus::Active && $this->query()->where('status', 'active')->where('is_owner', true)->orderBy('id')->limit(2)->lockForUpdate()->get(['id'])->get(1) === null) {
                throw new AuthException('membership_last_owner', 'The last active owner cannot be removed.', 409);
            }
            if ($status === MembershipStatus::Revoked) {
                $principal = $this->principals->resolve(new SubjectReference($target->subject_type, $target->subject_id), true);
                $this->assignments->sync($principal, [], []);
                if ($this->configuration->featureEnabled(AuthFeature::ApiTokens) && class_exists(PersonalAccessToken::class)) {
                    $tokenClass = $this->models->personalAccessTokenClass();
                    $this->boundary->query($tokenClass::query(), 'auth.tokens')->where('tokenable_type', $target->subject_type)->where('tokenable_id', $target->subject_id)->delete();
                }
            }
            if ($target->status !== $status) {
                $target->forceFill(['status' => $status, 'is_owner' => $target->is_owner && $status !== MembershipStatus::Revoked, 'revision' => $target->revision + 1])->save();
            }
            $this->audits->record($target->getConnection(), 'membership.'.$status->value, subject: new SubjectReference($target->subject_type, $target->subject_id), actor: $actor, metadata: $this->authorization->metadata($authority));

            return $target->refresh();
        }, 3);
    }

    /** Move administration between two active memberships without transferring the resource owner. */
    public function transfer(Authenticatable|SystemMutationContext $authority, Membership|string $membership, string $recipientId, int $expectedRevision): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Update);
        $candidate = $this->record($membership);
        $actor = $this->authorization->authorize($authority, 'nvl.auth.memberships.transferOwnership', $candidate);

        return $candidate->getConnection()->transaction(function () use ($candidate, $recipientId, $expectedRevision, $authority, $actor): OwnerMembership {
            $this->lock();
            $source = $this->record($candidate, true);
            $recipient = $this->record($recipientId, true);
            if ($source->revision !== $expectedRevision) {
                throw new AuthException('membership_revision_conflict', 'The membership revision is stale.', 409);
            }
            if (! $source->is_owner || $source->status !== MembershipStatus::Active || $recipient->status !== MembershipStatus::Active || $source->is($recipient)) {
                throw new AuthException('membership_ownership_invalid', 'Membership administration cannot be transferred.', 422);
            }
            $this->principals->resolve(new SubjectReference($recipient->subject_type, $recipient->subject_id), true);
            $recipient->forceFill(['is_owner' => true, 'revision' => $recipient->revision + 1])->save();
            $source->forceFill(['is_owner' => false, 'revision' => $source->revision + 1])->save();
            $this->audits->record($source->getConnection(), 'membership.ownership_transferred', subject: new SubjectReference($source->subject_type, $source->subject_id), actor: $actor, metadata: [...$this->authorization->metadata($authority), 'recipient_membership_id' => $recipient->id]);

            return $source->refresh();
        }, 3);
    }

    /** Protect all native last-owner responsibilities during a global principal mutation. */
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
        $ownerRows = $connection->table($model->getTable())->useWritePdo()->where('subject_type', $subject->type)->where('subject_id', $subject->identifier)->where('status', 'active')->where('is_owner', true)->orderBy('owner_scope_key')->get();
        foreach ($ownerRows as $row) {
            $lock = new OwnerMembershipLock;
            if ($lock->getConnection() !== $connection || $connection->table($lock->getTable())->where('owner_scope_key', $row->owner_scope_key)->lockForUpdate()->first() === null) {
                throw AuthException::invalidConfiguration('The native owner serialization row is unavailable.');
            }
            $active = $connection->table($model->getTable())->where('owner_scope_key', $row->owner_scope_key)->where('status', 'active')->where('is_owner', true)->orderBy('id')->limit(2)->lockForUpdate()->get(['id']);
            if ($active->count() < 2) {
                throw new AuthException('membership_last_owner', 'The principal retains last-owner responsibility.', 409);
            }
        }
    }

    /** Reload through the exact configured class and canonical owner predicate. */
    private function record(Membership|string $membership, bool $lock = false): OwnerMembership
    {
        $id = $membership instanceof Membership ? $membership->getKey() : $membership;

        return ModelKey::where($this->query(), $id)->when($lock, static fn (Builder $query) => $query->lockForUpdate())->first() ?? throw new OwnershipViolation('The membership is unavailable in this owner.');
    }

    /** @return Builder<OwnerMembership> */
    private function query(): Builder
    {
        $class = $this->models->ownerMembershipClass();

        return $this->boundary->query($class::query(), 'auth.memberships');
    }

    /** Serialize every membership mutation on one retained, unique source row. */
    public function lock(bool $prepare = false): void
    {
        $owner = $this->context->requireOwner();
        $model = new OwnerMembershipLock;
        $membership = new ($this->models->ownerMembershipClass())();
        if ($model->getConnection() !== $membership->getConnection() || $model->getConnection()->transactionLevel() < 1) {
            throw AuthException::invalidConfiguration('Membership serialization requires its owning source transaction.');
        }
        $attributes = $this->boundary->attributes('auth.membership_locks');
        if ($prepare) {
            $model->getConnection()->table($model->getTable())->insertOrIgnore(['id' => (string) Str::uuid(), ...$attributes, 'created_at' => now(), 'updated_at' => now()]);
        }
        $lock = $this->boundary->query(OwnerMembershipLock::query(), 'auth.membership_locks')->where('owner_scope_key', $owner->scopeKey())->lockForUpdate()->first();
        if (! $lock instanceof OwnerMembershipLock) {
            throw AuthException::invalidConfiguration('The owner membership lock has not been provisioned.');
        }
    }

    /** Return an authorized membership model. */
    public function find(Authenticatable $actor, Membership|string $membership): OwnerMembership
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $record = $this->record($membership);
        $this->management->authorize($actor, 'nvl.auth.memberships.view', $record);

        return $record;
    }

    /**
     * Return a paginated membership inventory.
     *
     * Without an explicit page size, the configured memberships per_page applies; either is
     * bounded to 1..maximum_per_page.
     *
     * @return LengthAwarePaginator<int, OwnerMembership>
     */
    public function paginate(Authenticatable $actor, ?string $search = null, ?int $perPage = null): LengthAwarePaginator
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $this->management->authorize($actor, 'nvl.auth.memberships.viewAny');
        if ($search !== null && mb_strlen($search) > 191) {
            throw new AuthException('invalid_membership_filter', 'Membership search is too long.', 422);
        }
        $query = $this->query();
        if ($search !== null && trim($search) !== '') {
            LiteralSearch::contains($query, ['subject_id', 'subject_type'], trim($search));
        }

        $perPage ??= $this->configuration->positiveInteger('features.memberships.settings.per_page', 25);

        return $query->orderBy('created_at')->orderBy('id')->paginate(max(1, min($perPage, $this->configuration->positiveInteger('features.memberships.settings.maximum_per_page', 100))));
    }

    /** Revoke only after the owning status transition rechecks last-owner containment. */
    public function revoke(Authenticatable|SystemMutationContext $authority, Membership|string $membership, int $expectedRevision): OwnerMembership
    {
        return $this->setStatus($authority, $membership, MembershipStatus::Revoked, $expectedRevision);
    }

    /** Discover only the explicitly supplied principal's active owner memberships.
     * @return Collection<int, array{owner: array{version: int, type: string, storage: string, keyType: string, key: string}, membership_id: string, status: MembershipStatus, revision: int}>
     */
    public function own(Authenticatable $subject): Collection
    {
        $this->features->assertAllowed(AuthFeature::Memberships, FeatureOperation::Read);
        $this->operations->central(AuthIdentityOperation::MembershipDiscovery, $subject);
        $reference = SubjectReference::fromAuthenticatable($subject);
        $this->readiness->assertActive('auth.memberships');
        $model = new ($this->models->ownerMembershipClass())();
        $rows = $model->getConnection()->table($model->getTable())->useWritePdo()->where('subject_type', $reference->type)->where('subject_id', $reference->identifier)->where('status', 'active')->orderBy('owner_scope_key')->get();

        return $rows->map(function (\stdClass $row): array {
            if (! is_string($row->owner_reference) || ! is_string($row->id) || ! is_int($row->revision) && ! is_string($row->revision)) {
                throw new OwnershipViolation('Membership discovery requires canonical persisted scalar identities.');
            }
            $owner = OwnerReference::fromJson($row->owner_reference);
            if ($row->owner_scope_key !== $owner->scopeKey()) {
                throw new OwnershipViolation('The membership partition is invalid.');
            }

            return ['owner' => $owner->toArray(), 'membership_id' => $row->id, 'status' => MembershipStatus::Active, 'revision' => (int) $row->revision];
        });
    }
}
