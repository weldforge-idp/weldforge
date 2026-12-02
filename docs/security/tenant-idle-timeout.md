# Per-tenant session idle timeout

*How the idle timeout works and how to set it per tenant — e.g. Britelink's
30-minute requirement (Dewald's Layer 4). Companion:
`docs/security/britelink-uam-security-layers.md`.*

## The two TTLs

A tenant carries two token lifetimes (`tenants.access_ttl_ms`,
`tenants.refresh_ttl_ms`), both nullable and both validated to **1 minute –
30 days** (`TenantService.validateTtl`):

| Field | What it bounds | Role |
|---|---|---|
| `accessTtlMs` | The **access token** (and the `wf_session` cookie) lifetime. | How long an access token stays valid between refreshes. Keep it short so a revoked or role-changed session stops working quickly. |
| `refreshTtlMs` | The **refresh token** lifetime, reset on every rotation. | **This is the idle timeout.** Refresh tokens are single-use and rotate; each rotation sets the new token's expiry to `now + refreshTtlMs`. Stay active and the window slides forward; stay idle longer than `refreshTtlMs` and the session is dead. |

Two caps sit above `refreshTtlMs`, whichever comes first
(`RefreshTokenService`):

- A confidential OIDC client's own `refreshTokenTtlSeconds`, if set, **overrides**
  the tenant value for that client (one consumer needing a fortnight does not
  move the browser sessions beside it).
- The **absolute** lifetime (WF-2, `APP_REFRESH_TOKEN_ABSOLUTE_LIFETIME_DAYS`,
  counted from sign-in) caps the total session regardless of activity, so a
  rotating family cannot live forever.

Precedence for the refresh (idle) window: **client TTL → tenant `refreshTtlMs` →
deployment default**, then clamped by the absolute cap.

## Setting it

Admin portal → Tenants → the tenant's settings, or the API:

```http
PUT /api/admin/tenants/{id}
{ "accessTtlMs": 300000, "refreshTtlMs": 1800000, "version": <n> }
```

Values are milliseconds. Out-of-range (<60_000 or >2_592_000_000) is rejected
`400`. The call is a normal admin call: it carries the tenant selector and is
audited.

## Britelink: a 30-minute idle timeout

Set on the Britelink tenant at onboarding:

- `refreshTtlMs = 1_800_000` (30 minutes) — the idle window: no activity for 30
  minutes ends the session.
- `accessTtlMs = 300_000` (5 minutes) — so a sign-out, lockout or role change
  takes effect within ~5 minutes, not at the end of the idle window.

The absolute cap (`APP_REFRESH_TOKEN_ABSOLUTE_LIFETIME_DAYS`) still bounds the
maximum session; the 30-minute idle window is the inactivity control Dewald's
checklist asks for. Any confidential client that legitimately needs longer sets
its own `refreshTokenTtlSeconds` without moving the browser sessions.

## Verifying

`scripts/Test-PrePromotion.ps1` checks the edge security headers (including that
the `Server` / `X-Powered-By` headers do not leak the server software). The idle
timeout itself is a per-tenant value read back from
`GET /api/admin/tenants/{id}` after onboarding.
