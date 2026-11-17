<?php

declare(strict_types=1);

namespace Nvl\Auth\Support;

use Illuminate\Database\Eloquent\Builder;
use Nvl\Support\Contracts\TextMatcher;

/**
 * Matches untrusted search text literally and case-insensitively through the host's TextMatcher.
 *
 * @internal
 */
final class LiteralSearch
{
    /**
     * Constrain a query to rows where any listed column contains the literal text.
     *
     * @param  Builder<*>  $query
     * @param  list<string>  $columns
     */
    public static function contains(Builder $query, array $columns, string $search): void
    {
        $matcher = app(TextMatcher::class);
        $query->where(static function (Builder $nested) use ($columns, $search, $matcher): void {
            foreach ($columns as $column) {
                $nested->setQuery($matcher->contains($nested->getQuery(), $column, $search, boolean: 'or'));
            }
        });
    }

    private function __construct() {}
}
