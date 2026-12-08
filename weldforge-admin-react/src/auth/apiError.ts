/**
 * The human-readable message from a failed auth call (CONF-7.3).
 *
 * `/api/**` errors are RFC 9457 problem documents: `detail` is the standard
 * member, `message` the legacy one the server still sends alongside it. We
 * read `detail` first so this keeps working when the legacy member is retired.
 *
 * `postPublic` (authApi.ts) rejects with an Error carrying `.status` and
 * `.body` (the parsed problem document), so both are read here.
 */
export function apiErrorMessage(err: unknown, fallback = ''): string {
  const body = (err as { body?: unknown } | null | undefined)?.body
  if (body && typeof body === 'object') {
    const { detail, message } = body as { detail?: unknown; message?: unknown }
    for (const candidate of [detail, message]) {
      if (typeof candidate === 'string' && candidate.trim()) return candidate
    }
  }
  // Fall back to the Error's own message when there's no problem body.
  const msg = (err as { message?: unknown } | null | undefined)?.message
  if (typeof msg === 'string' && msg.trim() && fallback === '') return msg
  return fallback
}

/** HTTP status of a rejected auth call, or null if not an HTTP error. */
export function apiErrorStatus(err: unknown): number | null {
  const s = (err as { status?: unknown } | null | undefined)?.status
  return typeof s === 'number' ? s : null
}
