<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Str;
use JsonException;
use Nvl\Auth\Contracts\AuthAuditContextProvider;
use Nvl\Auth\Enums\AuthFeature;
use Nvl\Auth\Events\AuthAuditRecorded;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\Models\AuthAudit;
use Nvl\Auth\ValueObjects\AuthEventContext;
use Nvl\Auth\ValueObjects\SubjectReference;
use Nvl\Support\Events\DomainEventDispatcher;
use Nvl\Support\Ownership\Contracts\OwnershipReadiness;
use Nvl\Support\Ownership\Enums\OwnershipContextMode;

/**
 * Persists an Auth audit against an already-captured ownership context.
 *
 * @internal
 */
final readonly class AuthAuditWriter
{
    /** Create the audit row writer. */
    public function __construct(private AuthConfiguration $configuration, private AuthAuditContextProvider $request, private DomainEventDispatcher $domainEvents, private OwnershipReadiness $readiness, private AuthExecutionContext $execution) {}

    /** @param array<string, mixed> $metadata
     * @param  array{}|array{actor_type: string, actor_id: string, effective_subject_type: string, effective_subject_id: string, impersonation_id: string}|null  $attribution
     */
    public function write(AuthEventContext $context, string $action, string $outcome, ?SubjectReference $subject, ?Authenticatable $actor, ?string $clientId, array $metadata, ?array $attribution = null): ?AuthAudit
    {
        if (array_intersect(array_keys($metadata), ['effective_subject_type', 'effective_subject_id', 'impersonation_id']) !== []) {
            throw new AuthException('reserved_audit_metadata', 'Impersonation attribution is reserved for the verified native context.', 422);
        }
        $attribution ??= $this->execution->facts() ?? [];
        if ($attribution !== []) {
            $metadata += ['effective_subject_type' => $attribution['effective_subject_type'], 'effective_subject_id' => $attribution['effective_subject_id'], 'impersonation_id' => $attribution['impersonation_id']];
        }
        if (! $this->configuration->featureEnabled(AuthFeature::Audit)) {
            return null;
        }
        $action = trim($action);
        $outcome = trim($outcome);
        if ($action === '' || mb_strlen($action) > 120 || $outcome === '' || mb_strlen($outcome) > 40) {
            throw AuthException::invalidConfiguration('Auth audit action or outcome exceeds its schema boundary.');
        }
        try {
            $encoded = json_encode($metadata, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new AuthException('invalid_audit_metadata', 'Auth audit metadata must be JSON-serializable.', 500, previous: $exception);
        }
        if (strlen($encoded) > 32768) {
            throw new AuthException('invalid_audit_metadata', 'Auth audit metadata exceeds 32 KiB.', 500);
        }
        $actorReference = $attribution !== [] ? new SubjectReference($attribution['actor_type'], $attribution['actor_id']) : ($actor instanceof Authenticatable ? SubjectReference::fromAuthenticatable($actor) : null);

        return (new AuthAudit)->getConnection()->transaction(function () use ($context, $action, $outcome, $subject, $actorReference, $clientId, $metadata): AuthAudit {
            $audit = $this->persist($context, ['action' => $action, 'outcome' => $outcome, 'subject_type' => $subject?->type, 'subject_id' => $subject?->identifier, 'actor_type' => $actorReference?->type, 'actor_id' => $actorReference?->identifier, 'client_id' => $clientId, 'ip_address' => $this->configuration->boolean('features.audit.settings.capture_ip', true) ? $this->bounded($this->request->ipAddress(), 64) : null, 'user_agent' => $this->configuration->boolean('features.audit.settings.capture_user_agent', true) ? $this->bounded($this->request->userAgent(), 1024) : null, 'request_id' => $this->bounded($this->request->requestId(), 128), 'metadata' => $metadata]);
            $this->domainEvents->dispatch(new AuthAuditRecorded($audit->identifier()), $audit->getConnection());

            return $audit;
        });
    }

    /** Persist only a closed identity-audit family outside normal owner admission.
     * @param  array<string,mixed>  $attributes
     */
    private function persist(AuthEventContext $context, array $attributes): AuthAudit
    {
        if (config('nvl-auth.ownership.scoped') !== true || $context->mode !== OwnershipContextMode::Central) {
            return AuthAudit::query()->create($attributes);
        }
        $action = $attributes['action'] ?? null;
        $allowed = ['impersonation.', 'registration.', 'authentication.', 'session.', 'client.', 'password.', 'magic_link.', 'magic_links.', 'security_code.', 'security_codes.', 'email_verification.', 'email_change.', 'email.verified', 'profile.', 'account.', 'totp.', 'passkey.', 'recovery_code.', 'recovery_codes.', 'social_identity.', 'membership.discovery'];
        if (! is_string($action) || ($attributes['client_id'] ?? null) !== null || ! array_any($allowed, static fn (string $prefix): bool => str_starts_with($action, $prefix))) {
            throw AuthException::invalidConfiguration('Only the closed central identity audit families can use this writer.');
        }
        $this->readiness->assertActive('auth.audits');
        $record = new AuthAudit;
        $record->forceFill([...$attributes, 'id' => (string) Str::uuid(), 'owner_scope_key' => 'central', 'owner_reference' => null, 'created_at' => now(), 'updated_at' => now()]);
        $record->getConnection()->table($record->getTable())->insert($record->getAttributes());

        return $record->newFromBuilder($record->getAttributes());
    }

    /** Truncate an optional value to a maximum number of bytes. */
    private function bounded(?string $value, int $maximumBytes): ?string
    {
        return $value === null ? null : substr($value, 0, $maximumBytes);
    }
}
