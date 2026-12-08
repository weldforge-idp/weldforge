/**
 * Leaving the SPA entirely — a full browser navigation to an already-validated
 * off-origin URL.
 *
 * This exists as a testing seam, exactly as the Angular `ExternalNavigator`
 * did: assigning `window.location.href` is not observable under jsdom, so a
 * component that redirects that way cannot have its redirect asserted — and
 * that is how the original open redirect survived. Behind this seam a test can
 * assert that we did NOT leave the origin for a hostile continuation, which is
 * the security property that matters.
 *
 * The URL passed here MUST already have been validated — see
 * `safeOidcReturnUrl` / `resolvePostAuthTarget` in oidcContinuation.ts. This
 * module performs no checking of its own, deliberately: validating here would
 * make it easy to assume it happens and skip it at the call site.
 */
let navigate: (url: string) => void = (url) => {
  window.location.href = url
}

export function externalNavigate(url: string): void {
  navigate(url)
}

/** Test seam: swap the navigation implementation. Returns a restore fn. */
export function setExternalNavigator(fn: (url: string) => void): () => void {
  const prev = navigate
  navigate = fn
  return () => {
    navigate = prev
  }
}
