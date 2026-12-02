-- WF-40 (P4): sign-in routing rules — home-realm discovery. An email domain is
-- routed to a specific SAML or social provider, first match by rank. Pure
-- additive config; nothing in the existing sign-in path changes until a tenant
-- creates a rule and the login page acts on the routing hint.
--
-- One rule per (tenant, email_domain): a domain has one home realm. Rank orders
-- the list and breaks any future ambiguity deterministically.

CREATE TABLE tenant_signin_rules (
    id           BIGSERIAL     PRIMARY KEY,
    tenant_id    BIGINT        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rank         INT           NOT NULL DEFAULT 0,
    email_domain VARCHAR(255)  NOT NULL,
    target_kind  VARCHAR(16)   NOT NULL,
    target_ref   VARCHAR(128)  NOT NULL,
    enabled      BOOLEAN       NOT NULL DEFAULT true,
    created_at   TIMESTAMP     NOT NULL,
    updated_at   TIMESTAMP     NOT NULL,
    CONSTRAINT uq_signin_rule_tenant_domain UNIQUE (tenant_id, email_domain)
);

CREATE INDEX idx_signin_rule_tenant ON tenant_signin_rules (tenant_id, rank);
