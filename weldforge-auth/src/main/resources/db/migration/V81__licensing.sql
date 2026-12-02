-- ============================================================================
-- V78 -- Licensing & Entitlement data model (WF-58, epic WF-52).
--
-- The per-seat licensing layer that makes WeldForge sellable as the UAM: a
-- licensing manager buys a quantity of seats of a product into a POOL, assigns
-- seats to named users, and each live assignment grants an ENTITLEMENT that
-- gates access to an app. See docs/product/uam-britelink-design.md section 3.
--
-- All new tables (live-data rule: nothing on existing tables changes, so this
-- applies cleanly to populated staging/production). Tenant-scoped rows use
-- ON DELETE RESTRICT, not CASCADE: these are commercial records (seats bought,
-- entitlements granted) and must not vanish silently if a tenant row is ever
-- removed — unlike the operational tables that CASCADE. Intra-licensing child
-- rows CASCADE from their parent.
-- ============================================================================

-- A sellable unit (SKU). Global, not tenant-scoped; seeded in code first (like
-- TierPricing), admin-managed later. `features` are the flags the SKU entitles.
CREATE TABLE IF NOT EXISTS products (
    id            BIGSERIAL PRIMARY KEY,
    product_code  VARCHAR(64) NOT NULL UNIQUE,
    name          VARCHAR(255) NOT NULL,
    features      JSONB,
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- A bulk purchase of seats of a product, owned by a tenant. `seats_used` is a
-- guarded counter maintained by the atomic seat claim (WF-59); the CHECK keeps
-- it within [0, seats_total].
CREATE TABLE IF NOT EXISTS license_pools (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    product_code  VARCHAR(64) NOT NULL REFERENCES products(product_code) ON DELETE RESTRICT,
    seats_total   INT NOT NULL,
    seats_used    INT NOT NULL DEFAULT 0,
    status        VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    valid_from    TIMESTAMPTZ,
    valid_until   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT license_pools_seats_chk  CHECK (seats_total >= 0 AND seats_used >= 0 AND seats_used <= seats_total),
    CONSTRAINT license_pools_status_chk CHECK (status IN ('ACTIVE', 'SUSPENDED', 'EXPIRED'))
);
CREATE INDEX IF NOT EXISTS idx_license_pools_tenant  ON license_pools (tenant_id);
CREATE INDEX IF NOT EXISTS idx_license_pools_product ON license_pools (product_code);

-- One seat of a pool bound to one user. Unassigning sets revoked_at (a seat is
-- freed, never hard-deleted), so history is kept. tenant_id is denormalised for
-- tenant-scoped queries and isolation.
CREATE TABLE IF NOT EXISTS seat_assignments (
    id            BIGSERIAL PRIMARY KEY,
    pool_id       BIGINT NOT NULL REFERENCES license_pools(id) ON DELETE CASCADE,
    tenant_id     BIGINT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    user_id       BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    assigned_by   VARCHAR(255),
    assigned_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at    TIMESTAMPTZ,
    revoked_by    VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_seat_assignments_pool   ON seat_assignments (pool_id);
CREATE INDEX IF NOT EXISTS idx_seat_assignments_tenant ON seat_assignments (tenant_id);
CREATE INDEX IF NOT EXISTS idx_seat_assignments_user   ON seat_assignments (user_id);
-- At most one LIVE seat per (pool, user): the partial unique index is what makes
-- the atomic claim safe against a double-assign race (same shape as the
-- refresh-token single-use index).
CREATE UNIQUE INDEX IF NOT EXISTS seat_assignments_active_uq
    ON seat_assignments (pool_id, user_id) WHERE revoked_at IS NULL;

-- What a live assignment grants: a product's features, optionally narrowed to a
-- single app (app_client_id NULL = all apps of the tenant). Surfaced to apps as
-- the `entitlements` token claim / introspection (WF-60).
CREATE TABLE IF NOT EXISTS entitlements (
    id             BIGSERIAL PRIMARY KEY,
    assignment_id  BIGINT NOT NULL REFERENCES seat_assignments(id) ON DELETE CASCADE,
    tenant_id      BIGINT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    product_code   VARCHAR(64) NOT NULL,
    app_client_id  VARCHAR(255),
    features       JSONB,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_entitlements_assignment ON entitlements (assignment_id);
CREATE INDEX IF NOT EXISTS idx_entitlements_tenant     ON entitlements (tenant_id);
