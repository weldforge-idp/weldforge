# <APP NAME> — STRIDE security review

*Template. Copy to `docs/<app>/SECURITY_REVIEW.md` and complete. One row per
identified threat; cite the control and its evidence. Reviewed with
`SECURITY.md` and signed off on the same PR (see
`docs/security/connecting-app-security-process.md`).*

App: `<name>` · Author: `<name>` · Date: `<YYYY-MM-DD>` ·
Data classification handled: `<e.g. PII / financial / none>`

## Trust boundaries

Briefly: where untrusted input crosses into the app (the UAM token, the browser,
upstream/downstream services, the data store), and what is trusted on each side.

```
<diagram or bullet list of boundaries>
```

## STRIDE

| # | Category | Threat (concrete) | Control | Evidence | Residual risk |
|---|---|---|---|---|---|
| S1 | Spoofing | | | | |
| T1 | Tampering | | | | |
| R1 | Repudiation | | | | |
| I1 | Information disclosure | | | | |
| D1 | Denial of service | | | | |
| E1 | Elevation of privilege | | | | |

Guidance per category (delete once filled):
- **Spoofing** — identity is the UAM's job; the app must verify the token
  (issuer, audience, signature, expiry) and never trust a self-asserted user id.
- **Tampering** — integrity of data in transit (TLS) and at rest; no trust of
  client-supplied authorization fields.
- **Repudiation** — every state change audited with the authenticated user +
  time; logs tamper-evident where it matters.
- **Information disclosure** — least-privilege data access, no secrets in logs,
  correct error handling, tenant isolation if multi-tenant.
- **Denial of service** — rate limiting, input size limits, bounded work per
  request, resource quotas.
- **Elevation of privilege** — server-side authorization on every action; roles
  from the UAM enforced, never UI-hidden; no mass-assignment.

## Accepted risks

| Risk | Why accepted | Owner | Review by |
|---|---|---|---|
| | | | |

## Sign-off

- [ ] Dewald van Staden — review accepted.
