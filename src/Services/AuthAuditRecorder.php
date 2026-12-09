<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Nvl\Auth\Contracts\AuthAuditRecorder as AuthAuditRecorderContract;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\AuthAudit;
use Nvl\Auth\ValueObjects\AuthEventContext;
use Nvl\Auth\ValueObjects\SubjectReference;

/**
 * Records package audit facts when the audit feature is enabled.
 *
 * @internal
 */
final readonly class AuthAuditRecorder implements AuthAuditRecorderContract
{
    /**
     * Create the audit recorder.
     */
    public function __construct(private AuthAuditWriter $writer, private AuthExecutionContext $execution) {}

    /**
     * Record one Auth audit when the audit feature is enabled.
     *
     * @param  array<string, mixed>  $metadata
     */
    public function record(string $action, string $outcome = 'success', ?SubjectReference $subject = null, ?Authenticatable $actor = null, ?string $clientId = null, array $metadata = []): ?AuthAudit
    {
        return $this->prepare($action, $outcome, $subject, $actor, $clientId, $metadata)();
    }

    /**
     * Capture execution attribution before a deferred native audit is registered.
     *
     * @internal
     *
     * @param  array<string, mixed>  $metadata
     * @return Closure(): ?AuthAudit
     */
    public function prepare(string $action, string $outcome = 'success', ?SubjectReference $subject = null, ?Authenticatable $actor = null, ?string $clientId = null, array $metadata = []): Closure
    {
        if (array_intersect(array_keys($metadata), ['effective_subject_type', 'effective_subject_id', 'impersonation_id']) !== []) {
            throw new AuthException('reserved_audit_metadata', 'Impersonation attribution is reserved for the verified native context.', 422);
        }
        $attribution = $this->execution->facts() ?? [];

        return fn (): ?AuthAudit => $this->writer->write(AuthEventContext::centralIdentity(), $action, $outcome, $subject, $actor, $clientId, $metadata, $attribution);
    }
}
