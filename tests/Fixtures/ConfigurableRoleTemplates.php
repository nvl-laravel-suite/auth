<?php

declare(strict_types=1);

namespace Nvl\Auth\Tests\Fixtures;

use Nvl\Auth\Contracts\RoleTemplateProvider;
use Nvl\Auth\ValueObjects\RoleTemplate;

/**
 * Contributes the role templates a test arranges.
 */
final class ConfigurableRoleTemplates implements RoleTemplateProvider
{
    /** @var list<RoleTemplate> */
    public static array $roles = [];

    /**
     * Return the arranged role templates.
     */
    public function roles(): array
    {
        return self::$roles;
    }
}
