import { useMemo, useState } from 'react'
import { Link as RouterLink, useNavigate, useSearchParams } from 'react-router-dom'
import Button from '@mui/material/Button'
import Link from '@mui/material/Link'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import { useAuth } from '../../auth/AuthProvider'
import { slugFromHost } from '../../auth/publicHost'
import { forwardOidcParams, readOidcReturnTo, safeOidcReturnUrl } from '../../auth/oidcContinuation'
import { externalNavigate } from '../../auth/externalNavigator'
import { apiErrorMessage, apiErrorStatus } from '../../auth/apiError'
import { AuthShell, useAuthBranding } from './AuthShell'
import { toSearch } from './search'

export function RegisterPage() {
  const state = useAuthBranding()
  const auth = useAuth()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const slug = useMemo(() => slugFromHost(), [])
  const forward = useMemo(() => forwardOidcParams(params), [params])

  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [disabled, setDisabled] = useState(false)

  function goToApp() {
    const target = safeOidcReturnUrl(readOidcReturnTo(params))
    if (target) externalNavigate(target)
    else navigate('/')
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const res = await auth.register({ name, email, password }, slug)
      setLoading(false)
      if (res?.token) {
        // Registered AND authenticated — resume the OIDC flow so the calling
        // app completes its own sign-up.
        goToApp()
      } else {
        // No token (needs MFA enrolment / email verification): send to sign-in
        // still carrying the continuation, so the flow survives.
        navigate({ pathname: '/login', search: toSearch(forward) })
      }
    } catch (err) {
      setLoading(false)
      // A 404 is the backend's signal that self-registration is off for this
      // tenant — show the "contact your administrator" panel, not an error.
      if (apiErrorStatus(err) === 404) setDisabled(true)
      else setError(apiErrorMessage(err, 'Could not create your account. Please try again.'))
    }
  }

  return (
    <AuthShell state={state} headline="Create your account" subline="Sign up to get started.">
      {!disabled ? (
        <Stack component="form" onSubmit={submit} className="wf-form" spacing={1.75}>
          <TextField
            label="Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoComplete="name"
            required
            fullWidth
          />
          <TextField
            label="Email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
            required
            fullWidth
          />
          <TextField
            label="Password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            required
            fullWidth
            helperText="Use a long passphrase: a few unrelated words work well. Passwords found in known data breaches are refused."
          />
          {error && <p className="wf-error">{error}</p>}
          <Button type="submit" variant="contained" size="large" disabled={loading}>
            {loading ? 'Creating account…' : 'Create account'}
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
            Self-registration is not available for this organization. Please contact your
            administrator to request an account.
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
