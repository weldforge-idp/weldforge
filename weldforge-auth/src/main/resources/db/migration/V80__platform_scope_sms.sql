-- WF-39 (P3): platform-wide vs tenant-own provider scope, shipping with SMS.
--
-- Two scopes for a provider (spec §P3):
--   * tenant  — the tenant's own keys, exactly as today (tenant_twilio_providers);
--   * platform — an operator-owned account any tenant may switch on WITHOUT its
--     own keys (WeldForge's own Twilio, per the WF-43 decision).
--
-- Platform secrets live in their own table so a tenant row can never expose
-- them, and the per-kind-table approach from the framework spec (Q1) is kept:
-- this is the SMS kind's platform table, mirroring tenant_twilio_providers
-- minus the tenant FK, plus an operator display name.
--
-- Per the WF-43 cost decision: platform SMS is default OFF, opt-in per tenant,
-- with a per-tenant monthly quota; usage is metered so cost is attributable.
-- A tenant with its own enabled Twilio config keeps using it unchanged; the
-- platform account is only ever reached when a tenant has opted in and has no
-- own enabled config. Nothing in the live sign-in path changes for a tenant
-- that does not opt in.

-- Operator-owned SMS accounts (platform scope). No tenant FK by design.
CREATE TABLE platform_twilio_providers (
    id                    BIGSERIAL    PRIMARY KEY,
    -- Operator-facing label, e.g. "WeldForge shared SMS".
    name                  VARCHAR(128) NOT NULL,

    -- Twilio Account SID — AC... (public identifier, not sensitive).
    account_sid           VARCHAR(128) NOT NULL,

    -- Twilio Auth Token — AES-GCM encrypted via EncryptedStringConverter,
    -- exactly as tenant_twilio_providers.auth_token_enc.
    auth_token_enc        TEXT         NOT NULL,

    -- E.164 number the platform SMS originates from.
    from_phone            VARCHAR(32)  NOT NULL,

    -- Optional Messaging Service SID for sender-pool routing.
    messaging_service_sid VARCHAR(128),

    -- Operator-set monthly send cap applied to every tenant that opts in
    -- (per-tenant, counted independently). NULL = no cap. The cost owner sets
    -- this, never a tenant, so a tenant cannot self-grant unlimited spend.
    default_monthly_quota INT,

    enabled               BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT platform_twilio_quota_chk CHECK (default_monthly_quota IS NULL OR default_monthly_quota >= 0)
);

-- A tenant's opt-in to a platform SMS account. One opt-in per tenant: a tenant
-- uses at most one platform SMS account. monthly_quota is an OPTIONAL operator
-- override; NULL means inherit the provider's default_monthly_quota. A tenant
-- toggles only enabled on/off — it never sets its own quota.
CREATE TABLE tenant_platform_sms_optin (
    id                   BIGSERIAL    PRIMARY KEY,
    tenant_id            BIGINT       NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    platform_provider_id BIGINT       NOT NULL REFERENCES platform_twilio_providers(id) ON DELETE RESTRICT,
    enabled              BOOLEAN      NOT NULL DEFAULT TRUE,
    monthly_quota        INT,
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at           TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT tenant_platform_sms_optin_uq UNIQUE (tenant_id),
    CONSTRAINT tenant_platform_sms_quota_chk CHECK (monthly_quota IS NULL OR monthly_quota >= 0)
);

-- Durable monthly usage counter for quota enforcement. One row per
-- (tenant, calendar month, UTC). Incremented atomically on each platform send
-- so the quota holds across restarts and replicas (unlike an in-memory count).
CREATE TABLE tenant_platform_sms_usage (
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    year_month  VARCHAR(7)  NOT NULL,            -- 'YYYY-MM' (UTC)
    sent_count  INT         NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, year_month)
);
