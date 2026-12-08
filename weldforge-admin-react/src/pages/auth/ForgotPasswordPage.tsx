import { useMemo, useState } from 'react'
import { Link as RouterLink, useSearchParams } from 'react-router-dom'
import Button from '@mui/material/Button'
import Link from '@mui/material/Link'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import { forgotPassword } from '../../auth/authApi'
import { slugFromHost } from '../../auth/publicHost'
import { forwardOidcParams, readOidcReturnTo } from '../../auth/oidcContinuation'
import { apiErrorMessage, apiErrorStatus } from '../../auth/apiError'
import { AuthShell, useAuthBranding } from './AuthShell'
import { toSearch } from './search'

export function ForgotPasswordPage() {
  const state = useAuthBranding()
  const [params] = useSearchParams()
  const slug = useMemo(() => slugFromHost(), [])
  const forward = useMemo(() => forwardOidcParams(params), [params])
  const oidcReturnTo = readOidcReturnTo(params)

  const [email, setEmail] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [sent, setSent] = useState(false)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      await forgotPassword({ email, returnTo: oidcReturnTo ?? undefined }, slug)
      setSent(true)
      setLoading(false)
    } catch (err) {
      if (apiErrorStatus(err) === 404) {
        setError(
          'Password recovery is not available for this organization. Please contact your administrator.',
        )
      } else {
        setError(apiErrorMessage(err, 'Something went wrong. Please try again.'))
      }
      setLoading(false)
    }
  }

  return (
    <AuthShell
      state={state}
      headline="Reset your password"
      subline="Enter your account email — if it's registered, we'll send a link."
    >
      {!sent ? (
        <Stack component="form" onSubmit={submit} className="wf-form" spacing={1.75}>
          <TextField
            label="Email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
            required
            fullWidth
          />
          {error && <p className="wf-error">{error}</p>}
          <Button type="submit" variant="contained" size="large" disabled={loading}>
            {loading ? 'Sending…' : 'Send reset link'}
          </Button>
          <div className="wf-links wf-links--center">
            <Link component={RouterLink} to={{ pathname: '/login', search: toSearch(forward) }}>
              Back to sign in
            </Link>
          </div>
        </Stack>
      ) : (
        <Stack className="wf-form" spacing={2}>
          <p className="wf-info">
            If that email is registered, a reset link has been sent. Check your inbox.
          </p>
          <Button
            component={RouterLink}
            to={{ pathname: '/login', search: toSearch(forward) }}
            variant="contained"
            size="large"
          >
            Back to sign in
          </Button>
        </Stack>
      )}
    </AuthShell>
  )
}
