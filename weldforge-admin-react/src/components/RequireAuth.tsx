import { useEffect, useState, type ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import Box from '@mui/material/Box'
import CircularProgress from '@mui/material/CircularProgress'
import { useAuth } from '../auth/AuthProvider'
import { takeOidcContinuation } from '../auth/oidcContinuation'
import { externalNavigate } from '../auth/externalNavigator'

function FullPageSpinner() {
  return (
    <Box sx={{ minHeight: '100vh', display: 'grid', placeItems: 'center' }}>
      <CircularProgress aria-label="Loading" />
    </Box>
  )
}

/**
 * Gate for the authenticated app. Signed out sends the browser to /login,
 * keeping where it was headed in returnUrl — a 401, never a 403, so an expired
 * session reads as "sign in again", not "you lack permission".
 *
 * "Signed out" is not "no token in this tab": AuthProvider's cold-load adopts a
 * cookie session (e.g. straight off a social-sign-in callback) before this gate
 * decides, so the guard waits for `bootstrapped`. On the way in it finishes any
 * interrupted OIDC flow left in sessionStorage (single-use, validated), sending
 * the user back to the relying party they started at rather than the portal.
 */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { bootstrapped, isAuthenticated } = useAuth()
  const location = useLocation()
  // Resolved once auth is known: a continuation to resume means we are leaving.
  const [leaving, setLeaving] = useState(false)

  useEffect(() => {
    if (!bootstrapped || !isAuthenticated) return
    const resume = takeOidcContinuation()
    if (resume) {
      setLeaving(true)
      externalNavigate(resume)
    }
  }, [bootstrapped, isAuthenticated])

  if (!bootstrapped) return <FullPageSpinner />
  if (!isAuthenticated) {
    const returnUrl = encodeURIComponent(location.pathname + location.search)
    return <Navigate to={`/login?returnUrl=${returnUrl}`} replace />
  }
  if (leaving) return <FullPageSpinner />
  return <>{children}</>
}
