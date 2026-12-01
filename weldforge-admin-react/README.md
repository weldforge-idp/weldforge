# weldforge-admin-react

The WeldForge admin portal, on the house standard stack: **React + Vite + MUI**,
React Query and React Router. It replaces the Angular `weldforge-admin-portal`
(epic WF-72). Design and migration plan: `docs/product/react-vite-migration.md`.

## Develop

```sh
npm install
npm run dev        # http://localhost:4210 ; /api is proxied to :8076
npm test           # vitest
npm run build      # tsc --noEmit && vite build -> dist/
```

Point the dev server at a deployed backend by copying `.env.example` to `.env`
and setting `VITE_API_BASE`.

## Carried-over invariants

- Access JWT in memory only (`src/auth/accessTokenStore.ts`); only the tenant
  slug is persisted. Cross-tab via BroadcastChannel.
- One tenant selector, refuse don't fall back: every admin call carries
  `X-WF-Tenant`; an `X-WF-Acting-Tenant` mismatch throws
  (`src/api/client.ts`). 401 routes to re-login, 403 does not.
- Per-tenant branding drives the MUI theme (`src/theme/`).

## Customising the login and password-reset forms

Branding comes from the tenant's `tenants.branding` JSON (admin portal
Tenants → Branding, or `PUT /api/admin/tenants/{id}`): `logoUrl`,
`primaryColor`, `primaryDarkColor`, `accentColor`, `bgColor`, `bg2Color`,
`textColor`, `displayFont`, `sansFont`, `tagline`, `eyebrow`, `headline`,
`ctaLabel`, plus `displayName`. `buildTheme()` maps these onto the MUI theme;
the auth pages serve per-tenant at `{slug}.sso.weldforge.org`.

## Container

`docker build -t weldforge-admin-react .` — multi-stage Vite build served by
nginx (SPA fallback). Drop-in for the SPA the ingress already serves.
