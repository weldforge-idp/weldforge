import { useEffect, useMemo, useState } from 'react'
import { Link as RouterLink, useNavigate, useSearchParams } from 'react-router-dom'
import Button from '@mui/material/Button'
import Link from '@mui/material/Link'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import { useAuth } from '../../auth/AuthProvider'
import type { MfaFactorType } from '../../auth/authApi'
import { slugFromHost } from '../../auth/publicHost'
import { forwardOidcParams, resolvePostAuthTarget } from '../../auth/oidcContinuation'
import { externalNavigate } from '../../auth/externalNavigator'
import { apiErrorMessage } from '../../auth/apiError'
import {
  fetchSocialProviders,
  signInWith,
  titleCase,
  type SocialProvider,
} from '../../auth/socialProviders'
import { assertPasskey, webauthnAvailable } from '../../auth/webauthn'
import { AuthShell, useAuthBranding } from './AuthShell'
import { toSearch } from './search'

type Step = 'credentials' | 'mfa'
type Mode = 'passkey' | 'totp' | 'backup'

export function LoginPage() {
  const state = useAuthBranding()
  const { config } = state
  const auth = useAuth()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const slug = useMemo(() => slugFromHost(), [])

  const [identifier, setIdentifier] = useState('')
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  const [backupCode, setBackupCode] = useState('')

  const [step, setStep] = useState<Step>('credentials')
  const [mode, setMode] = useState<Mode>('totp')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [socials, setSocials] = useState<SocialProvider[]>([])
  const [challengeToken, setChallengeToken] = useState<string | null>(null)
  const [factors, setFactors] = useState<MfaFactorType[]>([])

  const wauthn = useMemo(() => webauthnAvailable(), [])

  // Feature toggles: unbranded defaults to on; a tenant opts out explicitly.
  const registrationEnabled = config ? !!config.registrationEnabled : true
  const passwordRecoveryEnabled = config ? !!config.passwordRecoveryEnabled : true

  const tokens = state.tokens
  const tagline =
    (typeof tokens.tagline === 'string' && tokens.tagline) ||
    'Federated identity, forged into one trusted layer.'
  const ctaLabel = (typeof tokens.ctaLabel === 'string' && tokens.ctaLabel) || 'Enter the Forge'
  const headline =
    step === 'mfa'
      ? "Verify it's you"
      : (typeof tokens.headline === 'string' && tokens.headline) ||
        `Sign in to ${config?.displayName ?? 'WeldForge'}`
  const subline =
    step === 'mfa'
      ? 'Enter the 6-digit code from your authenticator app, or a backup code.'
      : tagline

  const forward = useMemo(() => forwardOidcParams(params), [params])

  useEffect(() => {
    if (!slug) return
    void fetchSocialProviders(slug).then(setSocials)
  }, [slug])

  const hasPasskey = factors.includes('WEBAUTHN')
  const hasAuthenticator = factors.some((f) => f === 'TOTP' || (f as string) === 'SMS')

  function goToApp() {
    const target = resolvePostAuthTarget(params)
    if (target.kind === 'external') externalNavigate(target.url)
    else navigate(target.route)
  }

  async function submitCredentials(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const res = await auth.login({ identifier, password }, slug)
      if (res.mfaRequired) {
        setChallengeToken(res.mfaChallengeToken ?? null)
        const f = res.availableFactors ?? []
        setFactors(f)
        setMode(f.includes('WEBAUTHN') ? 'passkey' : f.includes('TOTP') ? 'totp' : 'backup')
        setStep('mfa')
        setLoading(false)
      } else if (res.token) {
        goToApp()
      } else {
        setLoading(false)
      }
    } catch (err) {
      setError(apiErrorMessage(err, 'Invalid credentials'))
      setLoading(false)
    }
  }

  async function submitMfa(e: React.FormEvent) {
    e.preventDefault()
    if (!challengeToken) return reset()
    setError(null)
    setLoading(true)
    try {
      const body: Parameters<typeof auth.verifyMfa>[0] = {
        challengeToken,
        type: 'TOTP',
        ...(mode === 'backup' ? { backupCode } : { code: otp }),
      }
      const res = await auth.verifyMfa(body, slug)
      if (res.token) goToApp()
      else {
        setError('Incorrect code, try again')
        setLoading(false)
      }
    } catch {
      setError('Incorrect code, try again')
      setLoading(false)
    }
  }

  async function verifyWithPasskey() {
    if (!challengeToken) return reset()
    if (!wauthn) {
      setError('This browser cannot use passkeys. Use a backup code instead.')
      return
    }
    setError(null)
    setLoading(true)
    try {
      const webauthnResponse = await assertPasskey(challengeToken, slug)
      const res = await auth.verifyMfa({ challengeToken, type: 'WEBAUTHN', webauthnResponse }, slug)
      if (res.token) {
        goToApp()
        return
      }
      setError('That passkey was not accepted. Try again, or use a backup code.')
    } catch (err) {
      const name = (err as { name?: string } | null)?.name
      setError(
        name === 'NotAllowedError'
          ? 'Cancelled. Try again, or use a backup code.'
          : apiErrorMessage(err, 'Passkey verification failed. Try again, or use a backup code.'),
      )
    } finally {
      setLoading(false)
    }
  }

  function setModeReset(m: Mode) {
    setMode(m)
    setOtp('')
    setBackupCode('')
    setError(null)
  }

  function reset() {
    setStep('credentials')
    setChallengeToken(null)
    setFactors([])
    setOtp('')
    setBackupCode('')
    setMode('totp')
    setPassword('')
    setLoading(false)
    setError(null)
  }

  return (
    <AuthShell state={state} headline={headline} subline={subline}>
      {step === 'credentials' ? (
        <Stack component="form" onSubmit={submitCredentials} className="wf-form" spacing={1.75}>
          <TextField
            label="Email"
            type="email"
            value={identifier}
            onChange={(e) => setIdentifier(e.target.value)}
            autoComplete="username"
            required
            fullWidth
          />
          <TextField
            label="Password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
            fullWidth
          />
          {error && <p className="wf-error">{error}</p>}
          <Button type="submit" variant="contained" size="large" disabled={loading}>
            {loading ? 'Authenticating…' : ctaLabel}
          </Button>

          {socials.length > 0 && (
            <div className="wf-social">
              <div className="wf-social-sep">
                <span>or</span>
              </div>
              {socials.map((p) => (
                <Button
                  key={p.provider}
                  variant="outlined"
                  type="button"
                  onClick={() => signInWith(slug ?? '', p.provider, Object.fromEntries(params))}
                >
                  Continue with {p.displayName || titleCase(p.provider)}
                </Button>
              ))}
            </div>
          )}

          {(passwordRecoveryEnabled || registrationEnabled) && (
            <div className="wf-links">
              {passwordRecoveryEnabled && (
                <Link component={RouterLink} to={{ pathname: '/forgot-password', search: toSearch(forward) }}>
                  Forgot your password?
                </Link>
              )}
              {registrationEnabled && (
                <Link component={RouterLink} to={{ pathname: '/register', search: toSearch(forward) }}>
                  Create an account
                </Link>
              )}
            </div>
          )}
        </Stack>
      ) : (
        <Stack component="form" onSubmit={submitMfa} className="wf-form" spacing={1.75}>
          {mode === 'passkey' && (
            <>
              <p className="wf-sub">Use the passkey or security key registered to this account.</p>
              <Button
                variant="contained"
                size="large"
                type="button"
                disabled={loading || !wauthn}
                onClick={verifyWithPasskey}
              >
                {loading ? 'Waiting for authenticator…' : 'Continue with passkey'}
              </Button>
              {!wauthn && (
                <p className="wf-error">This browser cannot use passkeys. Use a backup code instead.</p>
              )}
            </>
          )}
          {mode === 'totp' && (
            <TextField
              label="Authenticator code"
              value={otp}
              onChange={(e) => setOtp(e.target.value)}
              slotProps={{ htmlInput: { maxLength: 6, inputMode: 'numeric', autoComplete: 'one-time-code' } }}
              autoFocus
              required
              fullWidth
            />
          )}
          {mode === 'backup' && (
            <TextField
              label="Backup code"
              value={backupCode}
              onChange={(e) => setBackupCode(e.target.value)}
              autoFocus
              required
              fullWidth
            />
          )}
          {error && <p className="wf-error">{error}</p>}
          {mode !== 'passkey' && (
            <Button type="submit" variant="contained" size="large" disabled={loading}>
              {loading ? 'Verifying…' : 'Verify'}
            </Button>
          )}
          <div className="wf-alt">
            {mode !== 'passkey' && hasPasskey && (
              <Button type="button" size="small" onClick={() => setModeReset('passkey')}>
                Use a passkey
              </Button>
            )}
            {mode !== 'totp' && hasAuthenticator && (
              <Button type="button" size="small" onClick={() => setModeReset('totp')}>
                Use authenticator code
              </Button>
            )}
            {mode !== 'backup' && (
              <Button type="button" size="small" onClick={() => setModeReset('backup')}>
                Use a backup code instead
              </Button>
            )}
            <Button type="button" size="small" onClick={reset}>
              Cancel
            </Button>
          </div>
        </Stack>
      )}
    </AuthShell>
  )
}
