# Security sign-off process for apps connecting to the UAM

*Dewald's rule — "build any system: security at every layer" — applies to every
application that signs in through WeldForge (the UAM), not just to WeldForge
itself. This document defines what each connecting app must produce and how it
is signed off. Companion: `docs/security/britelink-uam-security-layers.md` (the
UAM's own layer-by-layer mapping, and the worked example to copy from).*

## Why each app still has work to do

WeldForge provides **Layer 4** (single sign-in, RBAC, no app-managed passwords,
audit) and public-facing compensating controls. It does **not** secure the
connecting app's own host, network and software for it. Per the responsibility
split in the security-layers doc, every connecting app still owns **Layers 1–3**
for itself and must show it.

## What each connecting app produces

Two files, in the connecting app's own repo, under `docs/<app>/`:

1. **`SECURITY.md`** — maps each of the four layers to the app's actual control
   and the evidence (a file, a test, an infra manifest). Template:
   [`templates/connecting-app-SECURITY.md`](templates/connecting-app-SECURITY.md).
2. **`SECURITY_REVIEW.md`** — a STRIDE pass: each threat to the app, the control
   that answers it, and the evidence. Template:
   [`templates/connecting-app-SECURITY_REVIEW.md`](templates/connecting-app-SECURITY_REVIEW.md).

Both are living documents: written at onboarding, updated on any change to the
app's security posture (a new endpoint, a new data store, a new dependency gate).

## The sign-off workflow

1. The app team fills in both templates and opens (or updates) a PR — the
   onboarding PR, or the PR that changes the security posture.
2. **Every claimed control cites evidence.** A control with no evidence is a GAP
   with an action item and a date, not a tick.
3. **Dewald van Staden reviews and signs off on that PR.** Sign-off means the
   controls and their evidence are accepted; a GAP is accepted only with an
   owner and a review-by date. The sign-off is recorded in the PR (the sign-off
   block at the foot of `SECURITY.md`) — an approval comment is not enough on its
   own; the block is ticked and dated.
4. **The change is logged with Paul Masters** (change management): a one-line
   change record referencing the PR and the sign-off date.
5. Only then is the app's OIDC/SAML client enabled (or its scope widened) in the
   UAM.

## Cadence

- **Onboarding:** both files complete, Dewald signed off, before the client is
  enabled.
- **On change:** any change to the app's Layer 1–3 posture re-opens the sign-off
  on that PR.
- **Quarterly:** group→role mappings and access are reviewed by the tenant admin
  (the UAM records the review); open GAPs past their review-by date are escalated.

## For WeldForge itself

WeldForge's own `SECURITY.md` is `docs/security/britelink-uam-security-layers.md`
— the same shape, already filled in, and the reference example. Its one open GAP
(the dependency-vulnerability CI gate) is now closed by WF-55; its sign-off block
awaits Dewald in the same way.
