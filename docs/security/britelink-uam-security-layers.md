# WeldForge (the UAM) — Britelink security-layer compliance

*For Dewald's sign-off. Maps Britelink's internal "security at every layer"
checklist to WeldForge's actual controls and the evidence for each. Written
2026-12-01. WeldForge is positioned as the **UAM** (User Access Module): staff
reach their apps through it, it federates EntraID and other identity providers,
and it must be reachable by technicians and subcontractors from outside.*

## How to read this

The checklist was written for **internal, VLAN-only apps deployed on Windows /
IIS** (APP1, SQL1). WeldForge is not such an app: it is the identity platform the
others sign in to, it runs on **k3s / Linux** (not IIS), and it is **deliberately
public** (the UAM must reach outside subcontractors). So each control is tagged:

- **[WeldForge]** — the product enforces it; evidence is a file or test in this repo.
- **[Operator]** — the hosting environment enforces it (k3s / weloveIT infra), the
  Linux equivalent of a Windows/IIS control; evidence is in the infrastructure repo.
- **[Deploying app]** — the responsibility of each app that connects to the UAM;
  the UAM makes it *possible* but does not do it for them (Dewald: "every app that
  connects to the UAM still has to meet Layers 1–3 itself").
- **GAP** — a genuine WeldForge gap with an action item.

The two Layer-2 items Dewald adapts for the UAM ("VLAN only", "not published
through Cloudflare") do **not** apply: the UAM is public by design and compensates
with the controls below. Layer-4's "Windows sign-in" and "roles from AD groups"
*become the UAM's own job* — RBAC and API — which is exactly what WeldForge is.

---

## Layer 1 — Hardware and infrastructure

| Control | Owner | Evidence / note |
|---|---|---|
| OS patched, Defender on, no broad exclusions | **[Operator]** | k3s nodes (tech01/02/03), Linux; patching + host hardening is the infra repo's concern, not IIS/Defender. |
| BitLocker on app/DB volumes | **[Operator]** | Disk encryption is a node/volume concern; Postgres data lives on the node. Infra repo. |
| Only required services enabled | **[Operator]** | k3s workloads are declared in Flux manifests; no IIS feature surface. |
| Encrypted nightly DB backup, 30-day retention, tested restore | **[Operator]** | `postgres-backup` CronJob dumps to the node; a pre-deploy dump is taken before every migration. Retention/restore test is an infra runbook item. |
| CPU/memory/disk headroom checked | **[Operator]** | Prometheus/Grafana on tech01 (`docs/monitoring.md`, infra repo). |

**Layer 1 is almost entirely the operator's**, because WeldForge does not run on
the Windows/IIS stack the checklist describes. The one thing WeldForge owns here is
that a migration never runs without a pre-deploy database dump (house deploy rule).

## Layer 2 — Network

| Control | Owner | Evidence / note |
|---|---|---|
| HTTPS only, TLS 1.2+, HTTP refused/redirected, HSTS | **[WeldForge]** + **[Operator]** | HSTS is emitted by Spring's defaults (`SecurityConfig.java` header chain). Wildcard TLS via cert-manager `letsencrypt-dns` for `*.sso.weldforge.org`; Traefik redirects HTTP→HTTPS (infra). |
| Internal-CA cert for server name + alias | **[Operator]** | Public CA (Let's Encrypt) for the public UAM rather than an internal CA — the UAM is public by design. Per-tenant **internal PKI** (CA/CRL/OCSP) is a product feature for the apps. |
| Not port-forwarded / not public / no public DNS | **n/a (adapted)** | Dewald's adaptation: the UAM **is** public. Compensating controls: per-IP rate limiting (`RateLimitingFilter`), the app-authorization gate on `/api/admin/**`, tenant isolation from the DB up, and no public `/actuator`. |
| SQL connections encrypted (`Encrypt=True`) | **[Operator]** | Postgres TLS / in-cluster trust is an infra setting; WeldForge connects over the cluster network. |
| Edge proxy / per-site exception (ARR) | **[Operator]** | IIS-specific (BriteBot/ARR). The k3s equivalent is the Traefik ingress; WeldForge adds no IIS config. |

## Layer 3 — Software and request handling  *(this is where WeldForge owns the most)*

| Control | Owner | Evidence |
|---|---|---|
| Runtime + framework patched | **[WeldForge]** | Spring Boot 3.5.8 / Java 25; bumped each sprint. |
| **Pipeline fails on vulnerable/deprecated packages** | **GAP → action** | No dependency-vulnerability gate in CI today. **Action:** Dependabot added (`.github/dependabot.yml`) for automated vulnerable-dependency PRs; a blocking OWASP dependency-check / `mvn versions` gate in `ci.yml` is the follow-up (needs an NVD key + tuning). This is the one genuine Layer-3 gap. |
| CSP, no inline script | **[WeldForge]** | Nonce-based CSP on every response: `config/security/ContentSecurityPolicy.java`. Server-rendered pages use the per-request nonce, not inline script. |
| `X-Content-Type-Options: nosniff` | **[WeldForge]** | Spring default, kept (`SecurityConfig.java` note CONF-7.2). |
| `X-Frame-Options: DENY` | **[WeldForge]** | Spring default DENY, kept. |
| `Referrer-Policy` | **[WeldForge]** | `SAME_ORIGIN` (`SecurityConfig.java`) — deliberately not `no-referrer` (that broke same-origin POSTs). |
| `Server` / `X-Powered-By` removed | **[WeldForge]** + verify | Spring Boot emits no `X-Powered-By`; embedded Tomcat sends no `Server` header by default. **Verify at the edge** that Traefik adds none. |
| Anti-forgery on forms + API posts | **[WeldForge]** | The API is **stateless bearer-token** (no ambient cookie auth → CSRF n/a for `/api/**`). The one server-rendered POST, the OIDC consent form, carries a **signed anti-CSRF token** bound to user+tenant (`OidcAuthorizationController.verifyConsentCsrf`). The refresh cookie is `SameSite`. |
| Server-side permission checks (not UI-hidden) | **[WeldForge]** | Every `/api/admin/**` call is authorised server-side; cross-tenant access is re-resolved and **refused, never defaulted** (`CrossTenantSelectorFilter`, `docs/cross-tenant-admin-spec.md`). |
| Input validated + length-limited | **[WeldForge]** | Bean Validation (`@Valid`) across the request surface; `MalformedInputIntegrationTest` (313 cases) pins 400-not-500. |
| Parameterised DB queries only | **[WeldForge]** | JPA/Hibernate + Spring Data; no user-concatenated SQL. |
| Detailed errors off in prod; no secrets in logs | **[WeldForge]** | `GlobalExceptionHandler` returns typed problem bodies, not stack traces; mail bodies/tokens kept at DEBUG only; audit values redact secrets to a hint. |
| No CDNs / outside hosts | **[WeldForge]** | The admin SPA and auth pages serve their own assets; the CSP admits no third-party script origin. |

## Layer 4 — Sign-in and credentials  *(the UAM's own job)*

Dewald: Layer-4's "Windows sign-in" and "roles from AD groups" **become the UAM's
RBAC and API.** That is precisely what WeldForge is.

| Control | Owner | Evidence |
|---|---|---|
| Single sign-in, anonymous off | **[WeldForge]** | OIDC + SAML 2.0 SSO per tenant; EntraID federates in as an upstream. Apps register as OIDC/SAML clients and get sign-in from the UAM instead of Windows auth. |
| No application passwords | **[WeldForge]** / **[Deploying app]** | Apps authenticate **users** via OIDC/SAML and hold no user password store. A confidential OIDC client has one secret (shown once, stored hashed, rotatable) — the app keeps no user credentials of its own. |
| Integrated security to data / no secrets in config | **[Deploying app]** | Each app's own DB connection is its concern; the UAM removes the need for app-managed user credentials. WeldForge's own secrets are SOPS/age-encrypted (infra), never in source. |
| Least privilege | **[WeldForge]** | Scoped role grants (`feat/scoped-role-grants`), tenant-scoped admin, `READ_ONLY`/`TENANT_ADMIN`/`SUPER_ADMIN` roles; a super-admin acts in another tenant only via an audited `X-WF-Tenant` selector. |
| Roles from groups, with owner + review | **[WeldForge]** | **EntraID group sync via SCIM 2.0** + group→role mappings (`GroupRoleMappingController`); plus **home-realm discovery** (WF-40): `@britelinkmct.co.za` routes straight to their EntraID, while contractors not in EntraID use other methods. Group ownership/quarterly review is a tenant-admin process the UAM records. |
| 30-minute idle timeout | **[WeldForge]** (configurable) | Per-tenant access/refresh TTLs (`accessTtlMs`, refresh idle limit, default 30 days). **For Britelink:** set the access TTL to a 30-minute idle window in the tenant config. |
| Every change audited with user + time | **[WeldForge]** | Append-only `audit_events` with actor, tenant, target, timestamp and outcome; HMAC-signed audit webhooks for export. |
| No live data on workstations (ADR-004) | **[Deploying app]** | A data-handling rule for the apps/tooling, not the identity platform. |

## Across all layers

- **STRIDE threat model** — `docs/threat-model.md` (+ `docs/security/hardening-backlog.md`, `docs/security/review-2026-09-14.md`).
- **`SECURITY.md` mapping control → evidence** — this document.
- **Dewald signs off on the PR** — the sign-off block below; change logged with Paul Masters.

## Open gaps / action items

1. **Dependency-vulnerability CI gate (Layer 3)** — Dependabot added now; a blocking OWASP dependency-check / `mvn versions:display-dependency-updates` gate in `ci.yml` is the remaining step. *The one genuine WeldForge gap.*
2. **Verify `Server` header is stripped at the Traefik edge** (WeldForge emits none; confirm the edge adds none).
3. **Set Britelink's tenant to a 30-minute access-token idle window** (config, at onboarding).
4. **Per-connecting-app `SECURITY.md`** — each app on the UAM writes its own, meeting Layers 1–3; this document is the UAM's.

---

## Sign-off

- [ ] Dewald van Staden — reviewed, controls and evidence accepted.
- Change request logged with Paul Masters: _________________
