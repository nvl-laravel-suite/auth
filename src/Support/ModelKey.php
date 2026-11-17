<?php

declare(strict_types=1);

namespace Nvl\Auth\Support;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

/**
 * Keeps an identifier the key column cannot hold a portable not-found result.
 *
 * PostgreSQL rejects a malformed uuid or integer operand (SQLSTATE 22P02) and aborts the
 * surrounding transaction, while SQLite simply matches no row.
 *
 * @internal
 */
final class ModelKey
{
    /**
     * Constrain the query to the key, or to no row when the identifier cannot be stored in the key column.
     *
     * @template TModel of Model
     *
     * @param  Builder<TModel>  $query
     * @return Builder<TModel>
     */
    public static function where(Builder $query, mixed $identifier): Builder
    {
        return self::fits($query->getModel(), $identifier) ? $query->whereKey($identifier) : $query->whereRaw('1 = 0');
    }

    /** Whether the identifier is a value of the model's key column type. */
    public static function fits(Model $model, mixed $identifier): bool
    {
        if ($model->getKeyType() === 'int') {
            return is_int($identifier) || is_string($identifier) && preg_match('/\A[0-9]{1,19}\z/', $identifier) === 1 && (strlen($identifier) < 19 || strcmp($identifier, (string) PHP_INT_MAX) <= 0);
        }
        if (in_array(HasUuids::class, class_uses_recursive($model), true)) {
            return is_string($identifier) && Str::isUuid($identifier);
        }

        return is_string($identifier) || is_int($identifier);
    }

    private function __construct() {}
}
