<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use Nvl\Auth\Contracts\MembershipPrincipalResolver;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Support\ModelKey;
use Nvl\Auth\ValueObjects\SubjectReference;

/**
 * Resolves membership principals through the independently configured RBAC model.
 *
 * @internal
 */
final readonly class EloquentMembershipPrincipalResolver implements MembershipPrincipalResolver
{
    public function __construct(private AuthModelRegistry $models, private Container $container) {}

    public function resolve(SubjectReference $reference, bool $lock = false): Authenticatable
    {
        $class = config('nvl-auth.features.rbac.enabled') === true ? $this->models->rbacPrincipalClass() : $this->models->userClass();
        $model = new $class;
        if ($reference->type !== $model->getMorphClass()) {
            throw new AuthException('membership_principal_unavailable', 'The membership principal is unavailable.', 404);
        }
        $query = ModelKey::where($class::query(), $reference->identifier);
        if ($lock) {
            $query->lockForUpdate();
        }
        $principal = $query->first();
        if (! $principal instanceof Authenticatable) {
            throw new AuthException('membership_principal_unavailable', 'The membership principal is unavailable.', 404);
        }
        $this->assertEligible($principal);
        if (config('nvl-auth.features.rbac.enabled') === true) {
            $this->container->make(RbacPrincipalTracker::class)->track($principal);
        }

        return $principal;
    }

    public function assertEligible(Authenticatable $principal): void
    {
        if (! $principal instanceof Model
            || (method_exists($principal, 'isAuthenticationAllowed') && ! $principal->isAuthenticationAllowed())
            || ($principal->getAttribute('is_active') !== null && $principal->getAttribute('is_active') !== true)) {
            throw new AuthException('membership_principal_ineligible', 'The membership principal is ineligible.', 422);
        }
    }

    public function connectionName(): string
    {
        $name = (new ($this->models->rbacPrincipalClass()))->getConnection()->getName();
        if (! is_string($name) || trim($name) === '') {
            throw AuthException::invalidConfiguration('The RBAC principal connection must have a name.');
        }

        return $name;
    }
}
