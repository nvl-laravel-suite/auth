<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Config\Repository;
use Nvl\Auth\Exceptions\AuthException;
use Throwable;

/**
 * Memoizes adopted permission storage readiness for one request or job scope.
 *
 * @internal
 */
final class PermissionStorageReadiness
{
    private ?bool $teams = null;

    private ?AuthException $failure = null;

    /** Retain live configuration and the package role model boundary. */
    public function __construct(private readonly Repository $configuration, private readonly AuthModelRegistry $models) {}

    /** Reset memoized readiness checks for the current scope. */
    public function invalidate(): void
    {
        $this->teams = null;
        $this->failure = null;
    }

    /** Initialize team state only after adopted storage can be verified. */
    public function initialize(): bool
    {
        if ($this->failure !== null) {
            throw $this->failure;
        }
        if ($this->teams !== null) {
            return $this->teams;
        }
        try {
            $roleClass = $this->models->roleClass();
            $connection = (new $roleClass)->getConnection();
            $schema = $connection->getSchemaBuilder();
            $tables = $this->configuration->get('permission.table_names', []);
            if (! is_array($tables) || $tables === []) {
                throw AuthException::invalidConfiguration('Permission storage readiness requires configured tables.');
            }
            foreach ($tables as $table) {
                if (! is_string($table) || ! $schema->hasTable($table)) {
                    throw AuthException::invalidConfiguration('Permission storage readiness requires every adopted table.');
                }
            }
            $teams = false;
            if ($this->configuration->get('permission.teams') === true) {
                $teamKey = $this->configuration->get('permission.column_names.team_foreign_key', 'team_id');
                if (is_string($teamKey) && $teamKey !== '') {
                    $teams = true;
                    foreach (['roles', 'model_has_roles', 'model_has_permissions'] as $key) {
                        $table = $tables[$key] ?? null;
                        if (! is_string($table) || ! $schema->hasColumn($table, $teamKey)) {
                            $teams = false;
                            break;
                        }
                    }
                }
            }
            $this->teams = $teams;
            $this->configuration->set('permission.teams', $teams);

            return $teams;
        } catch (Throwable) {
            $this->failure = AuthException::invalidConfiguration('Adopted Auth permission storage readiness could not be established.');
            throw $this->failure;
        }
    }
}
