<?php

declare(strict_types=1);

use Nvl\Auth\Adapters\Laravel\LaravelPrincipalSessionContainment;
use Nvl\Auth\Definitions\Tables\AuthTables;
use Nvl\Auth\Models\Permission;
use Nvl\Auth\Models\PersonalAccessToken;
use Nvl\Auth\Models\Role;
use Nvl\Auth\Models\User;
use Nvl\Auth\Services\ConfiguredPrincipalAttributeMapper;
use Nvl\Auth\Services\DenySystemMutationAccess;
use Nvl\Auth\Services\EloquentRbacPrincipalAccess;
use Nvl\Auth\Services\LaravelGateAuthManagementAccess;
use Nvl\Auth\Services\PackagePermissionCatalog;
use Nvl\Auth\Services\PackageRoleTemplates;
use Nvl\Auth\Services\VerifiedInvitationRecipientProof;

/** Complete runtime defaults; publication sections are declared in ../resources/config/sections.json. */
return [
    'adoption' => [
        'spatie_storage' => ['enabled' => false],
        'maximum_manifest_bytes' => 1_048_576,
        'maximum_records' => 10_000,
    ],
    /*
    |--------------------------------------------------------------------------
    | Package ingress and storage
    |--------------------------------------------------------------------------
    */
    'enabled' => filter_var(env('NVL_AUTH_ENABLED', true), FILTER_VALIDATE_BOOL),
    'connection' => env('NVL_AUTH_DB_CONNECTION'),
    'migrations' => [
        'enabled' => true,
        'load_when_disabled' => false,
        'install_all' => false,
    ],
    'provider' => 'users',
    'password_broker' => env('NVL_AUTH_PASSWORD_BROKER'),
    'identifier' => env('NVL_AUTH_IDENTIFIER', 'email'),
    'services' => [
        'management_access' => LaravelGateAuthManagementAccess::class,
        'system_mutation_access' => DenySystemMutationAccess::class,
    ],

    /*
    |--------------------------------------------------------------------------
    | Host management authorization
    |--------------------------------------------------------------------------
    |
    | The configured-policy adapter only delegates aliases listed here. Missing
    | aliases or policy models deny access, so consumers opt into every decision.
    |
    */
    'management' => [
        'abilities' => [],
        'policy_models' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Feature flags and settings
    |--------------------------------------------------------------------------
    |
    | Disabled features reject new operations; explicit cleanup remains available.
    | Feature data is retained until explicitly revoked or pruned.
    |
    */
    'features' => [
        'registration' => [
            'enabled' => filter_var(env('NVL_AUTH_REGISTRATION_ENABLED', false), FILTER_VALIDATE_BOOL),
            'services' => ['admission' => null],
            'settings' => ['mode' => 'closed'],
        ],
        'authentication' => [
            'enabled' => filter_var(env('NVL_AUTH_AUTHENTICATION_ENABLED', true), FILTER_VALIDATE_BOOL),

            'services' => [
                'subject_resolver' => null,
                'identifier_resolver' => null,
                'login_metadata_recorder' => null,
                'eligibility' => null,
                'assurance' => null,
            ],
            'settings' => [],
        ],
        'principal_management' => [
            'enabled' => filter_var(env('NVL_AUTH_PRINCIPAL_MANAGEMENT_ENABLED', true), FILTER_VALIDATE_BOOL),

            'models' => ['user' => User::class],
            'services' => [
                'attribute_mapper' => ConfiguredPrincipalAttributeMapper::class, 'extension_mapper' => null,
                'account_confirmation' => null, 'authentication_policy' => null,
                'session_containment' => LaravelPrincipalSessionContainment::class,
            ],
            'settings' => [
                'default_locale' => env('APP_LOCALE', 'en'),
                'default_timezone' => 'UTC',
                'per_page' => 25,
                'maximum_per_page' => 100,
                'suggestion_limit' => 20,
                'attributes' => [
                    'id' => 'id',
                    'name' => 'name',
                    'email' => 'email',
                    'email_verified_at' => 'email_verified_at',
                    'email_identity_hash' => 'email_identity_hash',
                    'password' => 'password',
                    'active' => 'is_active',
                    'locale' => 'locale',
                    'timezone' => 'timezone',
                    'profile' => 'profile',
                    'preferences' => 'preferences',
                    'last_login_at' => 'last_login_at',
                    'last_login_ip' => 'last_login_ip',
                    'locked_until' => 'locked_until',
                    'remember_token' => 'remember_token',
                    'created_at' => 'created_at',
                    'updated_at' => 'updated_at',
                    'deleted_at' => 'deleted_at',
                ],
            ],
        ],
        'memberships' => [
            'enabled' => false,

            'services' => ['principal_resolver' => null],
            'settings' => ['per_page' => 25, 'maximum_per_page' => 100],
        ],
        'password' => [
            'enabled' => filter_var(env('NVL_AUTH_PASSWORD_ENABLED', true), FILTER_VALIDATE_BOOL),

            'services' => ['updater' => null, 'policy' => null],
            'settings' => [],
        ],
        'email_verification' => [
            'enabled' => filter_var(env('NVL_AUTH_EMAIL_VERIFICATION_ENABLED', false), FILTER_VALIDATE_BOOL),

            'settings' => ['ttl_minutes' => 60],
        ],
        'magic_links' => [
            'enabled' => filter_var(env('NVL_AUTH_MAGIC_LINKS_ENABLED', false), FILTER_VALIDATE_BOOL),

            'settings' => ['ttl_minutes' => 15, 'max_attempts' => 5, 'fallback_code_digits' => 6],
        ],
        'security_codes' => [
            'enabled' => filter_var(env('NVL_AUTH_SECURITY_CODES_ENABLED', false), FILTER_VALIDATE_BOOL),

            'settings' => ['ttl_minutes' => 10, 'digits' => 6, 'max_attempts' => 5],
        ],
        'invitations' => [
            'enabled' => filter_var(env('NVL_AUTH_INVITATIONS_ENABLED', false), FILTER_VALIDATE_BOOL),

            'services' => [
                'subject_resolver' => null,
                'registration_mapper' => null,
                'recipient_proof' => VerifiedInvitationRecipientProof::class,
            ],
            'settings' => [
                'ttl_hours' => 72,
                'resend_cooldown_seconds' => 60,
                'delivery_metadata_keys' => [],
            ],
        ],
        'totp' => [
            'enabled' => filter_var(env('NVL_AUTH_TOTP_ENABLED', false), FILTER_VALIDATE_BOOL),

            'settings' => [
                'issuer' => env('APP_NAME', 'Laravel'),
                'algorithm' => 'sha1',
                'digits' => 6,
                'period_seconds' => 30,
                'window' => 1,
                'secret_length' => 32,
            ],
        ],
        'passkeys' => [
            'enabled' => filter_var(env('NVL_AUTH_PASSKEYS_ENABLED', false), FILTER_VALIDATE_BOOL),

            'services' => ['ceremony' => null],
            'settings' => [
                'relying_party_id' => env('NVL_AUTH_PASSKEY_RP_ID'),
                'relying_party_name' => env('NVL_AUTH_PASSKEY_RP_NAME', env('APP_NAME', 'Laravel')),
                'origins' => array_values(array_filter(explode(',', (string) env('NVL_AUTH_PASSKEY_ORIGINS', '')))),
                'allow_subdomains' => false,
                'timeout_ms' => 60_000,
                'ceremony_ttl_seconds' => 300,
                'max_credentials_per_subject' => 20,
                'require_user_verification' => true,
                'resident_key' => 'required',
                'username_attribute' => env('NVL_AUTH_PASSKEY_USERNAME_ATTRIBUTE', env('NVL_AUTH_IDENTIFIER', 'email')),
                'display_name_attribute' => env('NVL_AUTH_PASSKEY_DISPLAY_NAME_ATTRIBUTE', 'name'),
                'user_handle_key' => env('NVL_AUTH_PASSKEY_USER_HANDLE_KEY'),
            ],
        ],
        'recovery_codes' => [
            'enabled' => filter_var(env('NVL_AUTH_RECOVERY_CODES_ENABLED', false), FILTER_VALIDATE_BOOL),

            'settings' => ['count' => 8, 'length' => 10],
        ],
        'social_identities' => [
            'enabled' => filter_var(env('NVL_AUTH_SOCIAL_IDENTITIES_ENABLED', false), FILTER_VALIDATE_BOOL),

            'services' => ['provider_factory' => null],
            'settings' => ['providers' => []],
        ],
        'clients' => [
            'enabled' => filter_var(env('NVL_AUTH_CLIENTS_ENABLED', false), FILTER_VALIDATE_BOOL),

            'settings' => [],
        ],
        'impersonation' => ['enabled' => false, 'services' => ['access' => null], 'settings' => ['duration_seconds' => 900]],
        'managed_sessions' => ['enabled' => false, 'settings' => ['absolute_lifetime_seconds' => 43200, 'admission_integrated' => false]],
        'sessions' => [
            'enabled' => filter_var(env('NVL_AUTH_SESSIONS_ENABLED', true), FILTER_VALIDATE_BOOL),

            'settings' => [],
        ],
        'api_tokens' => [
            'enabled' => filter_var(env('NVL_AUTH_API_TOKENS_ENABLED', false), FILTER_VALIDATE_BOOL),

            'services' => ['manager' => null, 'ability_provider' => null],
            'models' => ['personal_access_token' => PersonalAccessToken::class],
            'settings' => ['abilities' => [], 'namespace' => 'nvl-auth'],
        ],
        'rbac' => [
            'enabled' => filter_var(env('NVL_AUTH_RBAC_ENABLED', false), FILTER_VALIDATE_BOOL),

            'models' => [
                'role' => Role::class,
                'permission' => Permission::class,
                'principal' => null,
            ],
            'services' => [
                'permission_catalogs' => [PackagePermissionCatalog::class],
                'role_templates' => [PackageRoleTemplates::class],
                'principal_access' => EloquentRbacPrincipalAccess::class,
            ],
            'settings' => [
                'guard' => env('NVL_AUTH_RBAC_GUARD', 'web'),
                'super_admin_role' => env('NVL_AUTH_SUPER_ADMIN_ROLE', 'super-admin'),
                'role_option_limit' => 50,
                'permission_option_limit' => 100,
                'permission_group_limit' => 100,
                'identifier_resolution_limit' => 100,
            ],
        ],
        'audit' => [
            'enabled' => filter_var(env('NVL_AUTH_AUDIT_ENABLED', true), FILTER_VALIDATE_BOOL),

            'services' => ['recorder' => null],
            'settings' => ['capture_ip' => true, 'capture_user_agent' => true],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Optional HTTP API
    |--------------------------------------------------------------------------
    */

    /*
    |--------------------------------------------------------------------------
    | Extensible use-case pipelines
    |--------------------------------------------------------------------------
    */
    'pipelines' => [
        'login' => [],
        'logout' => [],
        'password_reset_requested' => [],
        'password_reset' => [],
        'invitation_issued' => [],
        'invitation_accepted' => [],
        'client_started' => [],
        'api_token_issued' => [],
        'registration' => [],
        'profile_update' => [],
        'credential_change' => [],
        'email_change' => [],
        'social_link_change' => [],
        'impersonation_started' => [],
        'impersonation_stopped' => [],

    ],

    'cleanup' => [
        // Environment values are strings; a non-integer value stays invalid and fails closed.
        'retention_days' => filter_var(env('NVL_AUTH_RETENTION_DAYS', 30), FILTER_VALIDATE_INT),
        'batch_size' => 250,
    ],

    /*
    |--------------------------------------------------------------------------
    | Configurable identity and provider table names
    |--------------------------------------------------------------------------
    |
    | These names are intentionally namespaced. Changing them after installation
    | requires a coordinated schema and data migration.
    |
    */
    'tables' => [
        'users' => AuthTables::Users,
        'roles' => AuthTables::Roles,
        'permissions' => AuthTables::Permissions,
        'model_has_permissions' => AuthTables::ModelHasPermissions,
        'model_has_roles' => AuthTables::ModelHasRoles,
        'role_has_permissions' => AuthTables::RoleHasPermissions,
        'personal_access_tokens' => AuthTables::PersonalAccessTokens,
        'password_reset_tokens' => AuthTables::PasswordResetTokens,
    ],
    'authorization' => ['guard' => env('NVL_AUTH_GUARD', 'web')],
];
