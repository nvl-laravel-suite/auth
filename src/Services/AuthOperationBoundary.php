<?php

declare(strict_types=1);

namespace Nvl\Auth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Nvl\Auth\Enums\AuthFeature;
use Nvl\Auth\Enums\AuthIdentityOperation;
use Nvl\Auth\Enums\FeatureOperation;
use Nvl\Auth\Exceptions\AuthException;
use Nvl\Auth\ValueObjects\SubjectReference;

/**
 * Admits central identity operations and validates persisted principals.
 *
 * @internal
 */
final readonly class AuthOperationBoundary
{
    /** Create the central-identity operation boundary. */
    public function __construct(private FeatureGate $features, private AuthModelRegistry $models) {}

    /** Admit one central identity operation and, when given, require its subject to be a persisted principal. */
    public function central(AuthIdentityOperation $operation, ?Authenticatable $subject = null): void
    {
        $feature = match ($operation) {
            AuthIdentityOperation::Impersonation => AuthFeature::Impersonation,
            AuthIdentityOperation::Registration => AuthFeature::Registration,
            AuthIdentityOperation::Login, AuthIdentityOperation::Logout => AuthFeature::Authentication,
            AuthIdentityOperation::Recovery, AuthIdentityOperation::Password => AuthFeature::Password,
            AuthIdentityOperation::VerifyEmail => AuthFeature::EmailVerification,
            AuthIdentityOperation::Profile => AuthFeature::PrincipalManagement,
            AuthIdentityOperation::Mfa => AuthFeature::Totp,
            AuthIdentityOperation::SocialIdentity => AuthFeature::SocialIdentities,
            AuthIdentityOperation::MembershipDiscovery => AuthFeature::Memberships,
        };
        $this->features->assertAllowed($feature, FeatureOperation::Read);
        if ($subject === null) {
            return;
        }
        $class = $this->models->userClass();
        $model = new $class;
        $reference = SubjectReference::fromAuthenticatable($subject);
        if (! $subject instanceof Model || $reference->type !== $model->getMorphClass() || ! $class::query()->where($model->getKeyName(), $reference->identifier)->exists()) {
            throw new AuthException('subject_unavailable', 'The authenticated subject is unavailable.', 404);
        }
    }

    /** Hook retained for global administration call sites. */
    public function requirePlatformAdministration(): void {}

    /** Hook retained for RBAC call sites. */
    public function rejectMixedRbacOperation(): void {}
}
