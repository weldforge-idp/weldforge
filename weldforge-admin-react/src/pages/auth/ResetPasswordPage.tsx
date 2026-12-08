import { useEffect, useMemo, useState } from 'react'
import { Link as RouterLink, useNavigate, useSearchParams } from 'react-router-dom'
import Button from '@mui/material/Button'
import Link from '@mui/material/Link'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import { resetPassword } from '../../auth/authApi'
import { slugFromHost } from '../../auth/publicHost'
import { apiErrorMessage } from '../../auth/apiError'
import { AuthShell, useAuthBranding } from './AuthShell'
import { toSearch } from './search'

export function ResetPasswordPage() {
  const state = useAuthBranding()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const slug = useMemo(() => slugFromHost(), [])
  const token = params.get('token')

  const [newPassword, setNewPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(
    params.get('token')
      ? null
      : 'This reset link is missing or invalid. Request a new one from the sign-in page.',
  )
  const [done, setDone] = useState(false)
  const [redirecting, setRedirecting] = useState(false)
  const [forward, setForward] = useState<Record<string, string>>({})

  // Redirect back to sign-in (carrying the server-returned continuation) once
  // a reset that began inside an app flow completes.
  useEffect(() => {
    if (!redirecting) return
    const t = setTimeout(() => navigate({ pathname: '/login', search: toSearch(forward) }), 1800)
    return () => clearTimeout(t)
  }, [redirecting, forward, navigate])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!token) return
    if (newPassword !== confirm) {
      setError('Passwords do not match.')
      return
    }
    setError(null)
    setLoading(true)
    try {
      const res = await resetPassword({ token, newPassword }, slug)
      setLoading(false)
      setDone(true)
      if (res.returnTo) {
        setForward({ oidcReturnTo: res.returnTo })
        setRedirecting(true)
      }
    } catch (err) {
      setError(apiErrorMessage(err, 'Could not reset your password. The link may be expired.'))
      setLoading(false)
    }
  }

  return (
    <AuthShell
      state={state}
      headline="Set a new password"
      subline="Enter and confirm your new password."
    >
      {!done ? (
        <Stack component="form" onSubmit={submit} className="wf-form" spacing={1.75}>
          <TextField
            label="New password"
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            autoComplete="new-password"
            required
            fullWidth
            helperText="Use a long passphrase: a few unrelated words work well. Passwords found in known data breaches are refused."
          />
          <TextField
            label="Confirm new password"
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
            required
            fullWidth
          />
          {error && <p className="wf-error">{error}</p>}
          <Button type="submit" variant="contained" size="large" disabled={loading || !token}>
            {loading ? 'Saving…' : 'Save password'}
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
            {redirecting
              ? 'Your password has been reset. Returning you to sign in…'
              : 'Your password has been reset. You can now sign in with the new password.'}
          </p>
          <Button
            component={RouterLink}
            to={{ pathname: '/login', search: toSearch(forward) }}
            variant="contained"
            size="large"
          >
            Continue to sign in
          </Button>
        </Stack>
      )}
    </AuthShell>
  )
}
