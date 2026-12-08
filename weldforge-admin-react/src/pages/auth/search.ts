/**
 * Serialise forwarded query params to a `?a=b` search string (empty string
 * when there is nothing to forward) for a react-router `to` location.
 */
export function toSearch(params: Record<string, string>): string {
  const q = new URLSearchParams(params).toString()
  return q ? `?${q}` : ''
}
