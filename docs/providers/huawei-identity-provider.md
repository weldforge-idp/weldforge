# Huawei ID as a social sign-in provider

*Added 2026-12-01. Status: implemented for the hand-written social-provider path
on `main`. When the descriptor framework (WF-37) lands, Huawei is picked up
automatically because the descriptor registry iterates `SocialProviderType`.*

## Why

Huawei ID (Huawei Account Kit) is the primary consumer identity for Huawei
devices and the Chinese/EMEA Huawei ecosystem. Supporting it lets a tenant offer
"Sign in with Huawei ID" with no code — the same per-tenant, bring-your-own-keys
model as every other social provider.

## What it is

Huawei ID speaks OpenID Connect over OAuth 2.0 (authorization code + PKCE). The
values below are from its published discovery document,
`https://oauth-login.cloud.huawei.com/.well-known/openid-configuration`
(fetched 2026-12-01):

| Field | Value |
|---|---|
| issuer (ID token `iss`) | `https://accounts.huawei.com` |
| authorization_endpoint | `https://oauth-login.cloud.huawei.com/oauth2/v3/authorize` |
| token_endpoint | `https://oauth-login.cloud.huawei.com/oauth2/v3/token` |
| jwks_uri | `https://oauth-login.cloud.huawei.com/oauth2/v3/certs` |
| userinfo_endpoint | **none** — claims ride in the ID token |
| scopes | `openid`, `profile`, `email` |
| token auth method | `client_secret_post` **only** (not HTTP Basic) |
| id_token signing | RS256, PS256 |
| PKCE | S256 |
| claims | `sub`, `email`, `email_verified`, `name`, `given_name`, `family_name`, `picture`, `locale`, `display_name` |

Two non-obvious points, each handled in the implementation:

1. **The issuer is `accounts.huawei.com`, not the host that serves discovery
   (`oauth-login.cloud.huawei.com`).** We set `issuerUri` to the former so ID
   token `iss` validation matches, and set `jwkSetUri` explicitly to the latter
   so signature validation needs no issuer-based discovery.
2. **Huawei rejects HTTP Basic on the token call** (its discovery lists
   `client_secret_post` only), so Huawei uses `CLIENT_SECRET_POST` while every
   other provider keeps `CLIENT_SECRET_BASIC`.

Like Apple, there is **no userinfo endpoint**: `userInfoUri` is null and claims
come from the verified ID token.

## Scope of the change

- `SocialProviderType.HUAWEI` (backend enum).
- Huawei endpoint defaults + the per-provider `client_secret_post` in
  `DatabaseClientRegistrationRepository`.
- `HUAWEI` added to the admin portal's `SocialProviderType` union and
  `SUPPORTED_PROVIDERS` list, so it is selectable in Tenants → Social login
  providers and offered on the sign-in page.
- Published on the marketing surfaces: `customer-identity.html`, `llms.txt`,
  `robots.txt`.
- No migration: a provider type is code, and per-tenant rows reuse the existing
  `tenant_social_providers` table unchanged.

**Not** in scope (follow-ups):
- A Huawei brand mark in `provider-icon` — the component is built to degrade to
  the plain text button for a provider with no mark, which is what Huawei does
  until the official asset is added.
- Region routing (Huawei runs separate DRCN/global instances); the global
  endpoints above are used.

## How a tenant turns it on

1. Register an app in the Huawei Developer / AppGallery Connect console, obtain
   the OAuth **client ID** and **client secret**, and set the redirect URI to
   `https://{slug}.sso.weldforge.org/login/oauth2/code/{slug}-huawei`
   (and/or the apex form).
2. In the admin portal: Tenants → Social login providers → add **Huawei ID**,
   paste the client ID and secret, enable.
3. The button appears on that tenant's sign-in page; users are provisioned
   locally on first sign-in, keyed on `(tenant, lower(email))` like every other
   provider, and the account's `sub` is the stable WeldForge user id.

## Acceptance

- A tenant with Huawei client ID/secret can complete an authorization-code sign-in
  and a user is provisioned with a verified email from the ID token.
- The token exchange uses `client_secret_post` (Basic is refused by Huawei).
- `acme-huawei` round-trips through `SocialRegistrationId` (covered by the
  enum-wide test).
- The ID token's `iss` (`accounts.huawei.com`) validates against the configured
  issuer; signatures validate against the JWKS.
