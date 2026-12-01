-- ============================================================================
-- V79 -- Admit LICENSING_MANAGER to the admin_role CHECK constraints (WF-61).
--
-- WF-61 added LICENSING_MANAGER to the AdminRole enum, but admin_role is
-- persisted to columns guarded by a CHECK that hardcodes the allowed values
-- (users since V21, service_accounts since V24). Without this, saving a user or
-- service account with the new role violates the check. admin_membership (V34)
-- has no such check, so grants there already work.
--
-- Live-data safe: every existing row holds one of the old values, which remain
-- in the set, so the new constraint is satisfied by all current data.
-- ============================================================================

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_admin_role_check;
ALTER TABLE users ADD CONSTRAINT users_admin_role_check
    CHECK (admin_role IN ('NONE', 'READ_ONLY', 'TENANT_ADMIN', 'LICENSING_MANAGER', 'SUPER_ADMIN'));

ALTER TABLE service_accounts DROP CONSTRAINT IF EXISTS service_accounts_admin_role_check;
ALTER TABLE service_accounts ADD CONSTRAINT service_accounts_admin_role_check
    CHECK (admin_role IN ('NONE', 'READ_ONLY', 'TENANT_ADMIN', 'LICENSING_MANAGER', 'SUPER_ADMIN'));
