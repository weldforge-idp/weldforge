package tech.cwvermaak.weldforge.service.audit;

/**
 * Canonical list of audit event type strings. Kept as constants (not an enum)
 * so adding a new event does not require a schema change and the same column
 * can hold events added by future modules without coordination.
 */
public final class AuditEventTypes {

    private AuditEventTypes() {}

    // Authentication
    public static final String AUTH_LOGIN_SUCCESS       = "auth.login.success";
    public static final String AUTH_LOGIN_FAILED        = "auth.login.failed";
    public static final String AUTH_LOGIN_MFA_REQUIRED  = "auth.login.mfa_required";
    public static final String AUTH_REGISTER            = "auth.register";
    public static final String AUTH_LOGOUT_RP_INITIATED = "auth.logout.rp_initiated";

    // MFA
    public static final String MFA_FACTOR_ENROLL      = "mfa.factor.enroll";
    public static final String MFA_FACTOR_ACTIVATE    = "mfa.factor.activate";
    public static final String MFA_FACTOR_REMOVE      = "mfa.factor.remove";
    public static final String MFA_CHALLENGE_SUCCESS  = "mfa.challenge.success";
    public static final String MFA_CHALLENGE_FAILED   = "mfa.challenge.failed";
    public static final String MFA_CHALLENGE_BLOCKED  = "mfa.challenge.blocked";
    public static final String MFA_SELF_RESET         = "mfa.self_reset";
    public static final String MFA_ADMIN_RESET        = "mfa.admin_reset";
    // B-AUTH-5 (F60): a self-service reset that was refused. Two names because
    // the two refusals are different events: a wrong password is a password
    // guess and feeds the account lockout, a wrong code is a failed factor
    // proof. The caller cannot tell them apart; the audit log can.
    public static final String MFA_SELF_RESET_DENIED  = "mfa.self_reset.denied";
    public static final String AUTH_MFA_RESET_DENIED  = "auth.mfa_reset.denied";
    /**
     * A WebAuthn assertion whose signature counter went backwards (CONF-3.3).
     * The spec's cloning signal: two authenticators holding the same credential
     * keep independent counters, so the lower one betrays the copy. The factor
     * is disabled and the assertion refused.
     */
    public static final String MFA_WEBAUTHN_COUNTER_REGRESSION = "mfa.webauthn.counter_regression";
    public static final String MFA_BACKUP_CODES_REGENERATED = "mfa.backup_codes.regenerated";

    // Tenant management
    public static final String TENANT_CREATE          = "tenant.create";
    public static final String TENANT_UPDATE          = "tenant.update";
    public static final String TENANT_DELETE          = "tenant.delete";
    public static final String TENANT_VERIFIED               = "tenant.verified";
    public static final String TENANT_UNVERIFIED             = "tenant.unverified";
    public static final String TENANT_VERIFICATION_REQUESTED = "tenant.verification.requested";
    /** V2b: the domain gate declined an auto-issue and queued the tenant for review. */
    public static final String TENANT_VERIFICATION_REVIEW_REQUIRED = "tenant.verification.review_required";
    /** V2b: a super-admin vouched for a queued tenant and the challenge was issued. */
    public static final String TENANT_VERIFICATION_REVIEW_APPROVED = "tenant.verification.review_approved";
    /** V2b/V2c: a super-admin dismissed a review flag without issuing a challenge. */
    public static final String TENANT_VERIFICATION_REVIEW_DISMISSED = "tenant.verification.review_dismissed";
    /** V2c: a tenant's slug matched a brand-sensitive watchword and was auto-flagged for review. */
    public static final String TENANT_SLUG_WATCHWORD_FLAGGED = "tenant.slug.watchword_flagged";
    public static final String TENANT_PROVISIONED_VIA_BILLING = "tenant.provisioned_via_billing";
    public static final String TENANT_TRIAL_SIGNUP = "tenant.trial_signup";

    /** Cross-tenant admin access via the X-WF-Tenant selector (cross-tenant-admin-spec.md). */
    public static final String ADMIN_CROSS_TENANT_ACCESS = "admin.cross_tenant.access";
    /** A cross-tenant switch that was refused (unknown tenant, or no membership reach). */
    public static final String ADMIN_CROSS_TENANT_DENIED = "admin.cross_tenant.denied";

    // V31: payment &amp; billing
    public static final String BILLING_ORDER_CREATED   = "billing.order.created";
    public static final String BILLING_ORDER_PAID      = "billing.order.paid";
    public static final String BILLING_ORDER_CANCELLED = "billing.order.cancelled";
    public static final String BILLING_ORDER_EXPIRED   = "billing.order.expired";
    public static final String BILLING_ORDER_REFUNDED  = "billing.order.refunded";
    public static final String BILLING_GATEWAY_CREATE  = "billing.gateway.create";
    public static final String BILLING_GATEWAY_UPDATE  = "billing.gateway.update";
    public static final String BILLING_GATEWAY_DELETE  = "billing.gateway.delete";
    public static final String BILLING_PROVISIONING_FAILED = "billing.provisioning.failed";

    // Provider config
    public static final String SOCIAL_PROVIDER_UPSERT = "social_provider.upsert";
    public static final String SOCIAL_PROVIDER_DELETE = "social_provider.delete";
    public static final String SOCIAL_PROVIDER_VERIFY = "social_provider.verify";
    /**
     * WF-47: a live end-user sign-in was refused by the upstream because the
     * tenant's configured client credentials are bad (invalid_client /
     * unauthorized_client), so the provider was auto-marked broken. Distinct
     * from the admin-triggered VERIFY so a webhook consumer can alert the tenant
     * admin on it specifically.
     */
    public static final String SOCIAL_PROVIDER_AUTO_BROKEN = "social_provider.auto_broken";
    public static final String SIGNIN_RULE_UPSERT = "signin_rule.upsert";
    public static final String SIGNIN_RULE_DELETE = "signin_rule.delete";
    public static final String SAML_PROVIDER_UPSERT   = "saml_provider.upsert";
    public static final String SAML_PROVIDER_DELETE   = "saml_provider.delete";

    // Twilio per-tenant config
    public static final String TWILIO_PROVIDER_UPSERT = "twilio_provider.upsert";
    public static final String TWILIO_PROVIDER_DELETE = "twilio_provider.delete";

    // Platform-scope SMS (WF-39 / P3). Operator manages the account; a tenant
    // opts in. No secret ever enters the metadata — only a masked SID / hint.
    public static final String PLATFORM_SMS_PROVIDER_UPSERT = "platform_sms_provider.upsert";
    public static final String PLATFORM_SMS_PROVIDER_DELETE = "platform_sms_provider.delete";
    public static final String TENANT_PLATFORM_SMS_OPTIN    = "tenant.platform_sms.optin";
    public static final String TENANT_PLATFORM_SMS_OPTOUT   = "tenant.platform_sms.optout";

    // SMS MFA
    public static final String MFA_SMS_CODE_SENT     = "mfa.sms.code_sent";

    // MFA policy + step-up
    public static final String MFA_POLICY_UPSERT        = "mfa.policy.upsert";
    public static final String MFA_ENROLLMENT_REQUIRED  = "mfa.enrollment_required";
    public static final String MFA_STEPUP_REQUIRED      = "mfa.stepup_required";

    // SAML IdP
    /** An AuthnRequest ID presented twice: the request left the SP's control (CONF-5.3). */
    public static final String SAML_AUTHNREQUEST_REPLAY = "saml.authnrequest.replay";
    public static final String SAML_IDP_ASSERTION_ISSUED = "saml_idp.assertion.issued";
    public static final String SAML_SP_CREATE            = "saml_idp.sp.create";
    public static final String SAML_SP_UPDATE            = "saml_idp.sp.update";
    public static final String SAML_SP_DELETE            = "saml_idp.sp.delete";

    // OIDC dynamic registration
    /** Admin-API client lifecycle; unaudited until 2026-09-11. */
    public static final String OIDC_CLIENT_CREATE           = "oidc.client.create";
    public static final String OIDC_CLIENT_UPDATE           = "oidc.client.update";
    public static final String OIDC_CLIENT_ROTATE_SECRET    = "oidc.client.rotate_secret";
    public static final String OIDC_CLIENT_DELETE           = "oidc.client.delete";
    public static final String OIDC_CLIENT_DYNAMIC_REGISTER = "oidc.client.dynamic_register";
    /** A client deleted its own registration through RFC 7592 (CONF-4.3). */
    public static final String OIDC_CLIENT_DYNAMIC_UPDATE   = "oidc.client.dynamic_update";
    public static final String OIDC_CLIENT_DYNAMIC_DELETE   = "oidc.client.dynamic_delete";

    // Per-tenant scope registry: the words shown on the consent screen.
    // Audited because editing them changes what a person is told they are
    // agreeing to, without changing what the scope actually grants.
    public static final String OIDC_SCOPE_UPSERT            = "oidc.scope.upsert";
    public static final String OIDC_SCOPE_DELETE            = "oidc.scope.delete";
    public static final String OIDC_SCOPE_REPLACE_ALL       = "oidc.scope.replace_all";

    // SAML SLO
    public static final String SAML_IDP_LOGOUT_INITIATED = "saml_idp.logout.initiated";
    /** An SP's LogoutRequest ended sessions on our side (CONF-5.2). */
    public static final String SAML_SP_LOGOUT            = "saml_idp.logout.sp_initiated";

    // Group-Role binding
    public static final String GROUP_ROLE_MAPPING_CREATE = "group_role.mapping.create";
    public static final String GROUP_ROLE_MAPPING_DELETE = "group_role.mapping.delete";
    public static final String GROUP_ROLE_APPLY          = "group_role.apply";

    // Federation rules (PRD FED-02 / FED-04)
    public static final String FEDERATION_RULES_UPDATE   = "federation.rules.update";

    // Service accounts (PRD TOK-03)
    public static final String SERVICE_ACCOUNT_CREATE = "service_account.create";
    public static final String SERVICE_ACCOUNT_ROTATE = "service_account.rotate";
    public static final String SERVICE_ACCOUNT_DELETE = "service_account.delete";

    // LDAP / AD upstream (PRD DIR-01 / DIR-02)
    public static final String LDAP_PROVIDER_UPSERT = "ldap_provider.upsert";
    public static final String LDAP_PROVIDER_DELETE = "ldap_provider.delete";
    /** P6 (WF-42): a test-connection against an LDAP provider, outcome recorded. */
    public static final String LDAP_PROVIDER_VERIFY = "ldap_provider.verify";

    // PKI (PRD §3.6 X50-01..X50-05)
    public static final String PKI_CA_CREATE         = "pki.ca.create";
    public static final String PKI_CERT_ISSUE        = "pki.cert.issue";
    public static final String PKI_CERT_REVOKE       = "pki.cert.revoke";
    public static final String PKI_CERT_EXPIRING     = "pki.cert.expiring";
    public static final String PKI_CLIENT_CERT_LOGIN = "pki.client_cert.login";

    // CRM provisioning (PRD §3.10 CRM-01..CRM-04)
    public static final String CRM_PROVIDER_UPSERT = "crm_provider.upsert";
    public static final String CRM_PROVIDER_DELETE = "crm_provider.delete";
    public static final String CRM_PROVISIONED    = "crm.provisioned";

    // Email verification
    public static final String AUTH_EMAIL_VERIFICATION_SENT = "auth.email.verification_sent";
    public static final String AUTH_EMAIL_VERIFIED          = "auth.email.verified";

    // Password reset
    public static final String AUTH_PASSWORD_RESET_REQUESTED = "auth.password_reset.requested";
    public static final String AUTH_PASSWORD_RESET_COMPLETED = "auth.password_reset.completed";
    public static final String ADMIN_PASSWORD_RESET_ISSUED   = "admin.password_reset.issued";
    public static final String AUTH_PASSWORD_CHANGED         = "auth.password.changed";
    public static final String AUTH_PASSWORD_CHANGE_FAILED   = "auth.password.change_failed";
    public static final String AUTH_PROFILE_UPDATED          = "auth.profile.updated";

    // User administration
    public static final String USER_DELETE            = "user.delete";
    public static final String USER_INVITED           = "user.invited";

    // Target types
    public static final String TARGET_USER               = "user";
    public static final String TARGET_ROLE               = "role";
    public static final String TARGET_TENANT             = "tenant";

    /**
     * Scoped role grants: a service account assigning roles under one name
     * prefix. The refusal is recorded as well as the success -- a request that
     * writes nothing leaves no other trace, and a downstream asking for a name
     * outside its namespace is the event worth seeing.
     */
    public static final String ROLE_GRANT_REPLACED       = "user.role_grant.replaced";
    public static final String ROLE_GRANT_ROLE_CREATED   = "user.role_grant.role_created";
    public static final String ROLE_GRANT_REFUSED        = "user.role_grant.refused";
    public static final String TARGET_MFA_FACTOR         = "mfa_factor";
    public static final String TARGET_SOCIAL_PROVIDER    = "social_provider";
    public static final String TARGET_SAML_PROVIDER      = "saml_provider";
    public static final String TARGET_SAML_SP            = "saml_service_provider";
    public static final String TARGET_GROUP_ROLE_MAPPING = "group_role_mapping";
    public static final String TARGET_OIDC_CLIENT        = "oidc_client";
    public static final String TARGET_OIDC_SCOPE         = "oidc_scope";
    public static final String TARGET_TWILIO_PROVIDER    = "twilio_provider";
    public static final String TARGET_PLATFORM_SMS_PROVIDER     = "platform_sms_provider";
    public static final String TARGET_TENANT_PLATFORM_SMS_OPTIN = "tenant_platform_sms_optin";
    public static final String TARGET_MFA_POLICY         = "mfa_policy";
    public static final String TARGET_SERVICE_ACCOUNT    = "service_account";
    public static final String TARGET_LDAP_PROVIDER      = "ldap_provider";
    public static final String TARGET_CERTIFICATE_AUTHORITY = "certificate_authority";
    public static final String TARGET_ISSUED_CERTIFICATE    = "issued_certificate";
    public static final String TARGET_CRM_PROVIDER          = "crm_provider";
    public static final String TARGET_SIGNIN_RULE           = "signin_rule";
    public static final String TARGET_LICENSE_POOL          = "license_pool";
    public static final String TARGET_SEAT_ASSIGNMENT       = "seat_assignment";

    // Licensing & Entitlement (WF-52 / WF-59).
    public static final String LICENSE_POOL_CREATED    = "license.pool.created";
    public static final String LICENSE_POOL_TOPPED_UP  = "license.pool.topped_up";
    public static final String LICENSE_SEAT_ASSIGNED   = "license.seat.assigned";
    public static final String LICENSE_SEAT_UNASSIGNED = "license.seat.unassigned";
}
