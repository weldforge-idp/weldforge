# WeldForge as the UAM — product design & build plan

*Architecture and design for turning WeldForge into the licensed, per-seat
**UAM** (User Access Module) pitched to BritelinkMCT. Written 2026-12-01.
Companion: `docs/security/britelink-uam-security-layers.md` (Dewald's security
layers → controls → evidence). Stack: Java 25, Spring Boot 3.5.8, Postgres +
Flyway, Angular admin SPA, k3s, TDD/BDD.*

## 1. Scope

WeldForge already federates identity (OIDC/SAML, EntraID upstream, SCIM group
sync, RBAC, per-tenant everything) and, this sprint cycle, gained **home-realm
discovery** (email domain → EntraID SSO), **Huawei ID**, the **self-service
trial**, and **invitation hardening**. To sell it per-seat to a corporate like
Britelink, four bodies of work remain. In priority order:

1. **Licensing & Entitlement** — the per-seat differentiator. A licensing
   manager buys seats in bulk and assigns them to named people/apps; access is
   gated on an entitlement, not just a user row. *Largest, most novel.*
2. **Passwordless primary sign-in** — "continue with phone" (SMS OTP) and email
   magic-link, so contractors with no EntraID and no password can get in.
3. **Identity-proofed account & username recovery** — recover a lost
   username/account by confirming identity through a third party, not only the
   account's own channels.
4. **Security-layer compliance & hardening** — close the one real gap
   (dependency-vulnerability CI gate) and operationalise Dewald's sign-off.

Already delivered and *not* re-scoped here: home-realm discovery (WF-40),
EntraID group sync + group→role RBAC, Huawei ID (WF-44), self-service trial
(WF-50), invitation email binding.

## 2. Context

```mermaid
graph LR
  subgraph Britelink tenant
    Staff[Staff with EntraID] -->|home-realm: @britelinkmct.co.za| Entra[(EntraID)]
    Contractor[Contractor, no EntraID] -->|magic-link / phone OTP| UAM
    Entra -->|OIDC/SAML federation + SCIM groups| UAM
  end
  UAM[WeldForge = the UAM]
  UAM -->|OIDC / SAML| AppA[App A]
  UAM -->|OIDC / SAML| AppB[App B]
  LM[Licensing manager / accountant] -->|buy + assign seats| UAM
  UAM -->|roles + entitlement claims| AppA
  AppA -->|checks permission server-side| AppA
```

The UAM is public (subcontractors reach it from outside), hardened per the
security-layers doc. Apps hold no user passwords; they consume sign-in, roles
and now **entitlements** from the UAM and enforce permission server-side.

---

## 3. Licensing & Entitlement

### 3.1 Problem

Today WeldForge counts **seats as a flat per-tenant `maxUsers` cap**. A product
sold per-seat needs: a *licensing manager* who buys a **quantity** of seats of a
**product/SKU**, a **pool** those seats live in, **assignment** of a seat to a
named person (or an app), and **entitlement** that gates access — all tenant
scoped, auditable, and reversible (unassign frees a seat).

### 3.2 Model

```mermaid
erDiagram
  TENANT ||--o{ LICENSE_POOL : owns
  PRODUCT ||--o{ LICENSE_POOL : "of SKU"
  LICENSE_POOL ||--o{ SEAT_ASSIGNMENT : "seats drawn from"
  USER ||--o{ SEAT_ASSIGNMENT : "assigned to"
  OIDC_CLIENT ||--o{ ENTITLEMENT_SCOPE : "app an entitlement applies to"
  SEAT_ASSIGNMENT ||--o{ ENTITLEMENT : grants
  LICENSE_POOL {
    id pk
    tenant_id fk
    product_code
    seats_total
    seats_used
    status
    valid_from
    valid_until
  }
  SEAT_ASSIGNMENT {
    id pk
    pool_id fk
    user_id fk
    assigned_by
    assigned_at
    revoked_at
  }
  ENTITLEMENT {
    id pk
    assignment_id fk
    product_code
    app_client_id
    features_json
  }
```

- **Product / SKU** — a sellable unit (e.g. `uam-standard`, `uam-pro`), with the
  feature flags it entitles. Seeded in code first (like `TierPricing`), later
  admin-managed.
- **LicensePool** — `(tenant, product, seats_total, seats_used, valid_from/until,
  status)`. A bulk purchase creates or tops up a pool. `seats_used` is derived
  from live assignments (a DB trigger or a guarded counter — same atomic-claim
  pattern as refresh-token single-use, to avoid over-assignment under
  concurrency).
- **SeatAssignment** — one seat of a pool bound to one user, with `assigned_by`,
  timestamps, and a `revoked_at` (unassign = free the seat). Unique on
  `(pool, user)` where `revoked_at is null`.
- **Entitlement** — what the assignment grants: product features, optionally
  narrowed to an app (`app_client_id`). Surfaced to apps as an **`entitlements`
  claim** in the token (and a `GET /entitlements` introspection endpoint).

### 3.3 Roles

New admin role **`LICENSING_MANAGER`** (tenant-scoped, below `TENANT_ADMIN`): may
buy/top-up pools and assign/unassign seats, but not change identity/security
config. An accountant persona maps to it. Fits the existing `AdminRole` +
scoped-grant model.

### 3.4 Flows

```mermaid
sequenceDiagram
  participant LM as Licensing manager
  participant UAM as WeldForge
  participant App
  LM->>UAM: POST /api/admin/license-pools {product, seats, ...}
  UAM-->>LM: pool created (seats_total=N, seats_used=0)
  LM->>UAM: POST /pools/{id}/assignments {userId} (xN)
  UAM-->>LM: seat assigned; seats_used++ (atomic, refused when full)
  Note over UAM: entitlement now active for that user
  App->>UAM: OIDC token / GET /entitlements
  UAM-->>App: entitlements claim (product, features, apps)
  App->>App: enforce feature access server-side
```

Enforcement points: at **sign-in / token issue** (no active entitlement for a
gated app ⇒ no access or a limited role), and at **seat assignment** (atomic
`seats_used < seats_total` check). Billing stays decoupled: a pool can be created
by an admin (manual/PO) or by the existing order funnel extended with a
`seats` quantity — reuse `OrderService`/`Subscription`, do **not** hold card data
(security-layers Layer 1 note).

### 3.5 Deltas

New: `product`, `license_pools`, `seat_assignments`, `entitlements` tables
(one migration); entities + repos; `LicenseService` (buy/topup/assign/unassign,
atomic seat claim) + `EntitlementService` (resolve for a user/app, emit claim);
`LicensePoolAdminController` + `SeatAssignmentController` under `/api/admin`;
`LICENSING_MANAGER` role + scoped grants; the `entitlements` token claim in
`OidcTokenService`; admin-portal screens (pools, assignments, a seat counter).
Audit every buy/assign/unassign with actor+time (Layer 4).

---

## 4. Passwordless primary sign-in

Two methods, one shared single-use-token core (reuse the atomic single-use claim
from B-OIDC-6/B-AUTH-6 so a code/link is strictly one-shot).

```mermaid
sequenceDiagram
  participant U as User (contractor)
  participant UAM
  U->>UAM: POST /api/auth/passwordless/start {email|phone}
  UAM->>U: emails magic-link / SMS 6-digit code (rate limited)
  U->>UAM: POST /api/auth/passwordless/verify {token|code}
  UAM->>UAM: single-use claim; resolve-or-provision user by (tenant, identifier)
  UAM-->>U: session (same as a password login)
```

- **Email magic-link** — short-lived signed token, single-use, domain-gated by
  the tenant's `allowedEmailDomains` (reuse `EmailDomainPolicy`), resolves the
  existing user row (never a second account — the invitation-binding rule).
- **Phone OTP** — reuse `TenantTwilioProvider` + the SMS/OTP plumbing that
  already backs SMS MFA; here as a *first* factor. Country-aware via the number.
- Both respect home-realm discovery: a `@britelinkmct.co.za` email still prefers
  EntraID SSO; passwordless is the contractor path.
- Rate limiting via `RateLimitingFilter` (RECOVERY bucket); audit each attempt.

New: `PasswordlessController` + `PasswordlessService`, a single-use
`passwordless_tokens` table (or reuse the token table with a type), login-page UI
("Continue with phone", email-first flow). No new provider type.

## 5. Identity-proofed account & username recovery

For a user who has lost access *and* their own channels (the Workspace-exit /
contractor case). Confirm identity through a **third party the user still
controls** before restoring access.

```mermaid
flowchart TD
  A[Start recovery: I cannot sign in] --> B{Proof available?}
  B -->|a still-linked social account| C[Re-verify that provider]
  B -->|an admin-vouched alternate email/phone| D[OTP to alternate channel]
  B -->|neither| E[Manual, tenant-admin approval + audit]
  C --> F[Match to the same user by verified sub/email]
  D --> F
  E --> F
  F --> G[Issue a scoped set-password / set-contact token]
  G --> H[User regains access; every step audited]
```

- **Username recovery** — given a verified alternate channel, tell the user which
  username(s)/tenant(s) the address holds (respecting the `(tenant, lower(email))`
  identity rule), without enumeration to an unverified requester.
- **Account recovery** — the flow above; always lands on the *same* user row
  (same `sub`), never a new account. Tenant policy sets which proofs are allowed;
  `SUPER_ADMIN`/`TENANT_ADMIN` can require manual approval for sensitive roles.
- Anti-abuse: rate limited, every attempt audited, step-up required to change a
  recovery channel, and a cool-down before a newly-added channel can be used.

New: `AccountRecoveryController`/`Service`, a `recovery_channels` concept
(verified alternates), reuse of social re-verification + OTP, admin UI for the
manual path. Security-sensitive: STRIDE pass + Dewald sign-off.

## 6. Security-layer compliance & hardening

Mostly done (see the security-layers doc). Remaining:

- **Dependency-vulnerability CI gate** — Dependabot added now (`.github/dependabot.yml`);
  a blocking OWASP dependency-check / `mvn versions` step in `ci.yml` is the gate.
- **Per-connecting-app `SECURITY.md`** process + Dewald PR sign-off, change logged
  with Paul Masters.
- **30-minute idle-timeout** tenant config for Britelink; verify the `Server`
  header is stripped at the Traefik edge.

## 7. Cross-cutting

Tenant isolation from the DB up (every new table carries `tenant_id` + RESTRICT
FK and tenant-scoped queries). Every new write audited (actor + time). New roles
flow through the existing `AdminRole`/scoped-grant machinery. Migrations follow
the live-data rule (nullable/defaulted, applies cleanly to populated prod).
BDD + integration tests per story; CI (`verify -Dtests.integration=true`) is the
gate. Each epic ships as its own PR stack, staging-first.

## 8. Build order → Proboulos

| Epic | Why first/last | Sprint |
|---|---|---|
| Security-layer compliance & hardening | small, unblocks the sign-off the sale needs | Sprint 10 (in flight) |
| Licensing & Entitlement | the sellable differentiator | Sprints 11–12 |
| Passwordless sign-in | contractor access; medium | Sprint 12 |
| Identity-proofed recovery | security-sensitive; after passwordless | Sprint 13 |

Epics / features / stories are on the Proboulos board (project **WF**) with these
sprints; see the EPIC items **WF-5x**.
