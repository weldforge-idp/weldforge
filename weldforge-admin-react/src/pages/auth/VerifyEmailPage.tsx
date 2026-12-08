import { useEffect, useMemo, useRef, useState } from 'react'
import { Link as RouterLink, useSearchParams } from 'react-router-dom'
import Button from '@mui/material/Button'
import Link from '@mui/material/Link'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import { resendVerification, verifyEmail } from '../../auth/authApi'
import { slugFromHost } from '../../auth/publicHost'
import { apiErrorMessage } from '../../auth/apiError'
import { AuthShell, useAuthBranding } from './AuthShell'

type Status = 'auto' | 'success' | 'failed' | 'resent'

export function VerifyEmailPage() {
  const state = useAuthBranding()
  const [params] = useSearchParams()
  const slug = useMemo(() => slugFromHost(), [])
  const token = params.get('token')

  const [status, setStatus] = useState<Status>('auto')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [resendEmail, setResendEmail] = useState('')
  const started = useRef(false)

  // Auto-verify the token on mount. Run once (StrictMode-safe) — a second
  // POST of a single-use token would 4xx and flip a good verify to "failed".
  useEffect(() => {
    if (started.current) return
    started.current = true
    if (!token) {
      setStatus('failed')
      setError('This verification link is missing the token. Request a fresh one below.')
      return
    }
    void verifyEmail(token, slug)
      .then(() => setStatus('success'))
      .catch((err) => {
        setStatus('failed')
        setError(apiErrorMessage(err, 'This verification link is invalid or has expired.'))
      })
  }, [token, slug])

  async function resend(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      await resendVerification(resendEmail, slug)
    } catch {
      /* Show the generic message regardless, to avoid account enumeration. */
    } finally {
      setStatus('resent')
      setLoading(false)
    }
  }

  const subline = status === 'auto' ? 'Confirming your email…' : null

  return (
    <AuthShell state={state} headline="Verify your email" subline={subline}>
      {status === 'auto' && (
        <Stack className="wf-form">
          <p className="wf-info">Hold on while we activate your account.</p>
        </Stack>
      )}

      {status === 'success' && (
        <Stack className="wf-form" spacing={2}>
          <p className="wf-info">Your email is verified. You can now sign in.</p>
          {/* An application only learns the address is verified from a NEW
              token: a session minted before this moment still says false. */}
          <p className="wf-info">
            If you are already signed in to an application, sign out and in again so it picks this
            up.
          </p>
          <Button component={RouterLink} to="/login" variant="contained" size="large">
            Continue to sign in
          </Button>
        </Stack>
      )}

      {status === 'failed' && (
        <Stack component="form" onSubmit={resend} className="wf-form" spacing={1.75}>
          <p className="wf-error">
            {error || 'This verification link is invalid or has expired.'}
          </p>
          <p className="wf-info">Enter your email below to receive a fresh verification link.</p>
          <TextField
            label="Email"
            type="email"
            value={resendEmail}
            onChange={(e) => setResendEmail(e.target.value)}
            autoComplete="email"
            required
            fullWidth
          />
          <Button type="submit" variant="contained" size="large" disabled={loading}>
            {loading ? 'Sending…' : 'Resend verification'}
          </Button>
          <div className="wf-links wf-links--center">
            <Link component={RouterLink} to="/login">
              Back to sign in
            </Link>
          </div>
        </Stack>
      )}

      {status === 'resent' && (
        <Stack className="wf-form" spacing={2}>
          <p className="wf-info">
            If that email is registered and unverified, a new verification link has been sent.
          </p>
          <Button component={RouterLink} to="/login" variant="contained" size="large">
            Back to sign in
          </Button>
        </Stack>
      )}
    </AuthShell>
  )
}
