package tech.cwvermaak.weldforge.model;

/**
 * Admin-console authorization role. Orthogonal to {@link Role} (which is
 * the tenant's own application-level RBAC). PRD ADM-02.
 */
public enum AdminRole {

    /** No admin console access at all. Default for new users. */
    NONE,

    /** Read-only access to the admin console for their own tenant. */
    READ_ONLY,

    /**
     * Full management access to their own tenant — users, roles, OIDC
     * clients, SAML providers, MFA policy, Twilio config, audit log.
     * Cannot create, delete, or inspect other tenants.
     */
    TENANT_ADMIN,

    /**
     * Licensing manager (WF-61). Tenant-scoped, below {@link #TENANT_ADMIN}: may
     * buy/top-up license pools and assign/unassign seats, but may NOT read or
     * change identity/security config (users, roles, OIDC/SAML, MFA, audit).
     * Deliberately NOT {@link #canRead()} or {@link #canWriteTenant()} — it is
     * admitted only to the licensing endpoints via {@link #canManageLicensing()},
     * not to the general admin surface. An accountant persona maps here.
     */
    LICENSING_MANAGER,

    /**
     * Platform-wide administration. Meaningful only as a GLOBAL admin
     * membership ({@code admin_membership} with {@code tenant_id = NULL}) or
     * on a {@code SUPER_ADMIN} service-account token — it then applies to
     * every tenant, present and future. Required for creating/deleting
     * tenants and granting admin memberships. A per-tenant {@code SUPER_ADMIN}
     * grant is downgraded to {@link #TENANT_ADMIN} — see
     * {@code docs/cross-tenant-admin-spec.md} section 5.
     */
    SUPER_ADMIN;

    /** True when this role may at least read the general admin console. */
    public boolean canRead() {
        return this == READ_ONLY || this == TENANT_ADMIN || this == SUPER_ADMIN;
    }

    /** True when this role may write within its own tenant. */
    public boolean canWriteTenant() {
        return this == TENANT_ADMIN || this == SUPER_ADMIN;
    }

    /**
     * True when this role may manage licensing (buy/top-up pools, assign and
     * unassign seats) within its own tenant. The licensing-specific capability,
     * held by the dedicated {@link #LICENSING_MANAGER} and by the broader
     * {@link #TENANT_ADMIN} / {@link #SUPER_ADMIN}.
     */
    public boolean canManageLicensing() {
        return this == LICENSING_MANAGER || this == TENANT_ADMIN || this == SUPER_ADMIN;
    }
}
