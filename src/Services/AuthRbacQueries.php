<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Nvl\Auth\Contracts\MembershipPrincipalResolver;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\Permission;
use Nvl\Auth\Models\Role;
use Nvl\Auth\Support\ModelKey;
use Nvl\Auth\ValueObjects\SubjectReference;

/**
 * Supplies canonical role queries and assignment principal reloads.
 *
 * @internal
 */
final readonly class AuthRbacQueries
{
    /** Create the guarded role query source. */
    public function __construct(
        private AuthModelRegistry $models,
        private AuthConfiguration $configuration,
        private MembershipPrincipalResolver $principals,
        private RbacPrincipalTracker $tracker,
    ) {}

    /** @return Builder<Role> */
    public function roles(): Builder
    {
        $class = $this->models->roleClass();

        return $class::query()->where('guard_name', $this->configuration->string('features.rbac.settings.guard', 'web'));
    }

    /** Find one role for the configured guard, optionally locking it. */
    public function role(string $id, bool $lock = false): Role
    {
        $query = ModelKey::where($this->roles(), $id);
        if ($lock) {
            $query->lockForUpdate();
        }

        return $query->first() ?? throw new AuthException('role_identifier_not_found', 'The requested role is unavailable.', 404);
    }

    /** @return Builder<Permission> */
    public function permissions(): Builder
    {
        $class = $this->models->permissionClass();

        return $class::query()->where('guard_name', $this->configuration->string('features.rbac.settings.guard', 'web'));
    }

    /** Reload and admit the principal that will receive roles or permissions. */
    public function assertAssignmentPrincipal(Authenticatable $principal): Authenticatable
    {
        $reloaded = $this->principals->resolve(SubjectReference::fromAuthenticatable($principal), true);
        if (! $reloaded instanceof Model) {
            throw AuthException::invalidConfiguration('RBAC assignment principals must be Eloquent models.');
        }
        $reloaded->unsetRelation('roles')->unsetRelation('permissions');
        $this->tracker->track($reloaded);

        return $reloaded;
    }
}
