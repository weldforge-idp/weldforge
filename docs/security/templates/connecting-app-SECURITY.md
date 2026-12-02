# <APP NAME> — security-layer compliance

*Template. Copy to `docs/<app>/SECURITY.md` in the connecting app's repo and
fill every row. For process and sign-off, see
`docs/security/connecting-app-security-process.md` in the weldforge repo. The
worked example is `docs/security/britelink-uam-security-layers.md`.*

> Each control cites evidence — a file path, a test name, an infra manifest, a
> dashboard. **A control with no evidence is a GAP**, with an owner and a
> review-by date, not a tick. Tag each row:
> **[App]** the app enforces it · **[Operator]** the hosting platform does ·
> **[UAM]** WeldForge provides it · **GAP** a real gap + action.

App: `<name>` · Repo: `<repo>` · UAM client id: `<oidc/saml client>` ·
Tenant: `<slug>` · Author: `<name>` · Date: `<YYYY-MM-DD>`

## Layer 1 — Hardware and infrastructure

| Control | Owner | Evidence / note |
|---|---|---|
| OS patched, host hardened, endpoint protection on | | |
| Disk / volume encryption on app + data volumes | | |
| Only required services exposed | | |
| Encrypted backups, retention set, restore tested | | |
| CPU / memory / disk headroom monitored | | |

## Layer 2 — Network

| Control | Owner | Evidence / note |
|---|---|---|
| HTTPS only, TLS 1.2+, HTTP redirected, HSTS | | |
| Valid server certificate (public or internal CA) | | |
| Exposure limited to what must be public | | |
| Encrypted connections to data stores | | |
| Edge proxy / WAF rules as applicable | | |

## Layer 3 — Software and request handling

| Control | Owner | Evidence |
|---|---|---|
| Runtime + framework patched | | |
| Pipeline fails on vulnerable / deprecated packages | | |
| CSP, no inline script | | |
| `X-Content-Type-Options: nosniff` | | |
| `X-Frame-Options` / frame-ancestors | | |
| `Referrer-Policy` set | | |
| `Server` / `X-Powered-By` stripped | | |
| Anti-forgery on state-changing requests | | |
| Server-side permission checks (not UI-hidden) | | |
| Input validated + length-limited | | |
| Parameterised DB queries only | | |
| Detailed errors off in prod; no secrets in logs | | |
| No third-party script origins / self-hosted assets | | |

## Layer 4 — Sign-in and credentials *(provided by the UAM)*

| Control | Owner | Evidence |
|---|---|---|
| Sign-in via the UAM (OIDC/SAML); anonymous off | **[UAM]** + [App] | App registered as `<client id>`; no app login page |
| No application-managed user passwords | **[App]** | App holds no user credential store |
| Least privilege; roles from the UAM | **[UAM]** + [App] | App enforces `<roles>` server-side |
| Idle timeout honoured | [App] | Session/token TTL: `<value>` |
| Every change audited with user + time | [App] | `<audit location>` |
| No live data on workstations | [App] | `<policy ref>` |

## Open gaps / action items

1. `<gap>` — owner `<name>`, review by `<YYYY-MM-DD>`.

## Sign-off

- [ ] Dewald van Staden — reviewed; controls and evidence accepted.
- Change request logged with Paul Masters: `<reference / date>`
