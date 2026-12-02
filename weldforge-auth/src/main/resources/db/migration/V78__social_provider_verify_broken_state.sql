-- WF-38 (P2): a social provider can be verified before use and marked broken
-- when its credentials are refused, so sign-in stops offering it rather than
-- failing at the provider.
--
-- All three columns are nullable / defaulted so this applies cleanly to the
-- populated production table: every existing row becomes broken=false with no
-- verification stamp, i.e. exactly its current behaviour. Grandfathered rows
-- stay enabled; only a broken row is blocked from being (re-)enabled.

ALTER TABLE tenant_social_providers
    ADD COLUMN broken            boolean      NOT NULL DEFAULT false,
    ADD COLUMN last_verified_at  timestamp    NULL,
    ADD COLUMN last_verify_error varchar(512) NULL;
