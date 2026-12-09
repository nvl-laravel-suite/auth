<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Relations\TextCastColumnComparison;

/**
 * Builds inverse RBAC queries scoped to an optional team/owner model and active memberships.
 *
 * @internal
 */
final readonly class OwnerRbacRelations
{
    public function __construct(private AuthModelRegistry $models) {}

    /**
     * @template TOwner of Model
     *
     * @param  TOwner  $resource
     * @param  'role'|'permission'  $kind
     * @return MorphToMany<Model&Authenticatable, TOwner>
     */
    public function users(Model $resource, string $kind, ?Model $owner = null): BelongsToMany
    {
        $principalClass = $this->models->rbacPrincipalClass();
        $related = new $principalClass;
        if ($related->getConnection() !== $resource->getConnection()) {
            throw AuthException::invalidConfiguration('RBAC inverse queries require one actual source.');
        }
        $table = config('permission.table_names.model_has_'.($kind === 'role' ? 'roles' : 'permissions'));
        $foreign = config('permission.column_names.'.$kind.'_pivot_key', $kind.'_id');
        $morph = config('permission.column_names.model_morph_key', 'model_id');
        if (! is_string($table) || ! is_string($foreign) || ! is_string($morph)) {
            throw AuthException::invalidConfiguration('RBAC requires explicit inverse table metadata.');
        }
        $relation = $resource->morphedByMany($principalClass, 'model', $table, $foreign, $morph);

        if (config('permission.teams') === true && $owner instanceof Model) {
            $teamKey = config('permission.column_names.team_foreign_key', 'team_id');
            if (is_string($teamKey) && $teamKey !== '') {
                $relation->wherePivot($teamKey, $owner->getKey());
            }
        }

        if (! $owner instanceof Model || config('nvl-auth.features.memberships.enabled') !== true) {
            return $relation;
        }

        $class = $this->models->ownerMembershipClass();
        $membership = new $class;
        if ($membership->getConnection() !== $resource->getConnection()) {
            throw AuthException::invalidConfiguration('Membership projection requires one actual source.');
        }
        $ownerKey = $owner->getKey();
        if (! is_string($ownerKey) && ! is_int($ownerKey)) {
            throw AuthException::invalidConfiguration('Membership projection requires a scalar owner key.');
        }
        $membershipTable = $membership->getTable();
        $ownerType = $owner->getMorphClass();
        $ownerId = (string) $ownerKey;

        $relation->getQuery()->whereExists(static function (Builder $query) use ($membershipTable, $related, $ownerType, $ownerId): void {
            $query->selectRaw('1')->from($membershipTable);
            $subject = $query->getGrammar()->wrap($membershipTable.'.subject_id');
            $principal = $query->getGrammar()->wrap($related->qualifyColumn($related->getKeyName()));
            if ($query->getGrammar() instanceof PostgresGrammar) {
                $query->whereRaw(new TextCastColumnComparison($subject, $principal));
            } else {
                $query->whereColumn($membershipTable.'.subject_id', $related->qualifyColumn($related->getKeyName()));
            }
            $query->where($membershipTable.'.subject_type', $related->getMorphClass())
                ->where($membershipTable.'.owner_type', $ownerType)
                ->where($membershipTable.'.owner_id', $ownerId)
                ->where($membershipTable.'.status', 'active');
        });

        return $relation;
    }
}
