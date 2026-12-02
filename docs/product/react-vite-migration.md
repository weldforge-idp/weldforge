# Admin portal → React + Vite + MUI — migration design

*Decision 2026-12-01 (Wimpie, urgent). Epic **WF-72**. Companion board:
WF-73…WF-84. This replaces the Angular `weldforge-admin-portal` with a
React + Vite + MUI SPA (`weldforge-admin-react`), on the house standard stack.*

## 1. Why / scope

The house frontend standard is **React + Vite**. The admin portal is the only
real SPA in the repo; the marketing site (`weldforge-www`) is static HTML and is
out of scope. The backend (`weldforge-auth`) is untouched — it already serves
JSON + OIDC/SAML and the portal is a pure client.

**Sequencing (owner's call, 2026-12-01): parallel track.** Stand up the React
portal now, migrate existing screens, and build **all net-new Britelink screens
(licensing, passwordless, recovery) in React only**, so nothing is built twice.
The Britelink backend sprints proceed unaffected. Cut over from Angular to React
when the React portal is feature-complete.

## 2. Stack mapping

| Angular portal | React portal |
|---|---|
| Angular 21, zoneless + signals | React 18 + hooks |
| Angular Material (M2) + per-tenant branding | **MUI v6** themed from the same `tenants.branding` tokens |
| `@tanstack/angular-query` | `@tanstack/react-query` (same mental model) |
| Angular Router + guards | React Router + route guards |
| `HttpClient` + `auth.interceptor` | `fetch` wrapper (`src/api/client.ts`) |
| `AccessTokenStore` (in-memory, B-WF-15) | `src/auth/accessTokenStore.ts` (same contract) |
| `ng build` + nginx image | `vite build` + nginx image (same shape) |
| Vitest | Vitest (shared) |

## 3. Carried-over invariants (do not regress)

- **Access JWT lives in memory only** (B-WF-15). Only the non-secret tenant slug
  (`wf_session_tenant`) is persisted, for cold-load refresh naming. Boot-time
  purge of any legacy `access_token` in storage. Cross-tab via `BroadcastChannel`.
- **One tenant selector, refuse don't fall back.** Every admin call carries the
  tenant (`X-WF-Tenant`); a response whose `X-WF-Acting-Tenant` disagrees is a
  409, surfaced as an error — never silently accepted. Row-scoped screens pass
  the row's slug on *every* call (no load-once-in-ngOnInit equivalent).
- **401 ≠ 403.** A signed-out admin is sent to re-login, not shown a permissions
  error.
- **Per-tenant auth-form branding.** login / forgot-password / reset-password /
  register / verify-email render the tenant's branding (logoUrl, colours, fonts)
  and the verified/unverified badge, at the tenant subdomain. Feature toggles
  (`registrationEnabled`, `passwordRecoveryEnabled`, `emailVerificationRequired`,
  `returnToCallerEnabled`) are honoured.
- **OIDC continuation**: the SPA reads `oidcReturnTo` and resumes the authorize
  flow after login.

## 4. Project layout (`weldforge-admin-react/`)

```
src/
  main.tsx            app entry: Theme + CssBaseline + QueryClient + Router
  router.tsx          route table + guards
  theme/
    branding.ts       TenantBranding token type + default
    theme.ts          buildTheme(branding, mode) -> MUI Theme
  auth/
    accessTokenStore.ts   in-memory JWT + cross-tab + persisted tenant slug
  api/
    client.ts         fetch wrapper: bearer + X-WF-Tenant + acting-tenant guard
  pages/              one folder per feature as they migrate
```

## 5. Build order → board (WF-72)

| Story | What |
|---|---|
| WF-73 | **Scaffold** (this PR): Vite+React+TS+MUI+Router+Query, theme from branding, api client, token store, Docker+nginx, CI job. |
| WF-74 | Auth & session core (store, fetch interceptor, refresh, cross-tab, OIDC continuation). |
| WF-75 | Tenant-branded auth pages. |
| WF-76 | App shell + shared UI (nav, tenant picker, data-table, forms, 401/403). |
| WF-77…82 | Migrate Tenants, Users, Roles+GroupRoleMappings, Service Accounts, Audit, Security/MFA. |
| WF-83 | Provider-framework screens (descriptor-driven), built React-only. |
| WF-84 | Cutover: switch the SPA host to the React build, parity checklist, retire the Angular portal. Staging first. |

## 6. Cutover

The React build is a drop-in for the SPA the ingress already serves (`/` and the
tenant subdomains). We run both builds until parity, switch the ingress image,
run a `Test-PrePromotion`-style parity pass on staging, then production, then
delete `weldforge-admin-portal`. No backend or ingress-route change is needed
beyond the image swap.
