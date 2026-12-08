import { get as webauthnGet, supported as webauthnSupported } from '@github/webauthn-json'

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

/** Whether this browser can run a WebAuthn ceremony at all. */
export function webauthnAvailable(): boolean {
  return typeof window !== 'undefined' && webauthnSupported()
}

/**
 * Ask the server for the assertion request that goes with an MFA challenge.
 * Mid-login the challenge token stands in for the session the user does not
 * have yet. Public endpoint (challenge-token authenticated), so plain fetch
 * with the tenant header; never the bearer-attaching apiFetch.
 */
async function startAssertion(
  challengeToken: string,
  tenant?: string | null,
): Promise<{ publicKey: string }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (tenant) headers['X-Tenant-Slug'] = tenant
  const res = await fetch(`${BASE}/api/auth/mfa/webauthn/assertion/start`, {
    method: 'POST',
    credentials: 'include',
    headers,
    body: JSON.stringify({ challengeToken }),
  })
  if (!res.ok) throw new Error(`assertion start failed: ${res.status}`)
  return (await res.json()) as { publicKey: string }
}

/**
 * Run the browser half of a passkey assertion for an in-progress MFA
 * challenge and return the serialised credential to hand to /mfa/verify.
 *
 * Seam-free `navigator.credentials` is unmockable under jsdom; the ceremony
 * runner is swappable via {@link setWebauthnCeremony} so tests can assert the
 * contract either side of it without a real authenticator.
 */
export async function assertPasskey(
  challengeToken: string,
  tenant?: string | null,
): Promise<string> {
  const started = await startAssertion(challengeToken, tenant)
  const options = JSON.parse(started.publicKey)
  // The Yubico library serialises under { publicKey: {...} }; tolerate flat too.
  const credential = await ceremony(options.publicKey ? options : { publicKey: options })
  return JSON.stringify(credential)
}

let ceremony: (options: unknown) => Promise<unknown> = (options) =>
  webauthnGet(options as Parameters<typeof webauthnGet>[0])

/** Test seam: swap the ceremony runner. Returns a restore fn. */
export function setWebauthnCeremony(fn: (options: unknown) => Promise<unknown>): () => void {
  const prev = ceremony
  ceremony = fn
  return () => {
    ceremony = prev
  }
}
