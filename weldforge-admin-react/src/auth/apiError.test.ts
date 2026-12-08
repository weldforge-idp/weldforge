import { describe, it, expect } from 'vitest'
import { apiErrorMessage, apiErrorStatus } from './apiError'

describe('apiErrorMessage', () => {
  it('prefers the RFC 9457 detail member', () => {
    const err = { body: { detail: 'Password found in a breach', message: 'legacy' } }
    expect(apiErrorMessage(err, 'fallback')).toBe('Password found in a breach')
  })

  it('falls back to the legacy message member', () => {
    expect(apiErrorMessage({ body: { message: 'old style' } }, 'fallback')).toBe('old style')
  })

  it('uses the fallback when there is no usable problem body', () => {
    expect(apiErrorMessage({ body: {} }, 'fallback')).toBe('fallback')
    expect(apiErrorMessage(null, 'fallback')).toBe('fallback')
    expect(apiErrorMessage({ body: { detail: '   ' } }, 'fallback')).toBe('fallback')
  })

  it("uses the Error's own message only when no explicit fallback is given", () => {
    expect(apiErrorMessage(new Error('boom'))).toBe('boom')
    expect(apiErrorMessage(new Error('boom'), 'fallback')).toBe('fallback')
  })
})

describe('apiErrorStatus', () => {
  it('reads a numeric status', () => {
    expect(apiErrorStatus({ status: 404 })).toBe(404)
  })
  it('returns null when absent', () => {
    expect(apiErrorStatus({})).toBeNull()
    expect(apiErrorStatus(new Error('x'))).toBeNull()
  })
})
