<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Nvl\Auth\Contracts\AuthManagementAccess;
use Nvl\Auth\Exceptions\AuthException;

/**
 * Applies the host's business authorization contract consistently.
 *
 * @internal
 */
final readonly class ManagementAuthorizer
{
    /**
     * Create a management authorizer.
     */
    public function __construct(
        private AuthManagementAccess $access,
        private AuthOperationBoundary $operations,
        private AuthExecutionContext $execution,
    ) {}

    /**
     * Require a package management ability.
     */
    public function authorize(
        Authenticatable $actor,
        string $ability,
        mixed $target = null,
    ): void {
        if (! str_ends_with($ability, '.view') && ! str_ends_with($ability, '.viewAny')) {
            $this->execution->assertNativeMutationAllowed();
        }
        if (! $this->access->allows($actor, $ability, $target)) {
            throw new AuthException('forbidden', 'This Auth management operation is not authorized.', 403);
        }
        if (str_starts_with($ability, 'nvl.auth.users.') || str_starts_with($ability, 'nvl.auth.clients.')
            || $ability === 'nvl.auth.rbac.managePermissions') {
            $this->operations->requirePlatformAdministration();
        }
    }
}
