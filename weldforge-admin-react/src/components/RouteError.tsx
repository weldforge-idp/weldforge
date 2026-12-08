import { Navigate, useRouteError } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Button from '@mui/material/Button'
import { ForbiddenError, UnauthenticatedError } from '../api/client'
import { ForbiddenPage } from '../pages/ForbiddenPage'

function problemDetail(err: unknown): string | null {
  const problem = (err as ForbiddenError | null)?.problem
  if (problem && typeof problem === 'object' && 'detail' in problem) {
    const d = (problem as { detail?: unknown }).detail
    if (typeof d === 'string' && d.trim()) return d
  }
  return null
}

/**
 * Route-level error boundary. Maps the two auth outcomes the API client raises
 * to the right response — the 401-vs-403 distinction, in one place:
 *   - UnauthenticatedError (genuine 401, refresh exhausted) -> /login.
 *   - ForbiddenError (403) -> the 403 page, never a re-login.
 * Anything else renders a generic failure with a reload.
 *
 * Screens surface these by letting their data-fetch errors throw during render
 * (e.g. react-query `throwOnError: true`), so this boundary catches them.
 */
export function RouteError() {
  const err = useRouteError()

  if (err instanceof UnauthenticatedError) {
    return <Navigate to="/login?reason=session_expired" replace />
  }
  if (err instanceof ForbiddenError) {
    return <ForbiddenPage detail={problemDetail(err)} />
  }

  const message = err instanceof Error ? err.message : 'Something went wrong.'
  return (
    <Box sx={{ textAlign: 'center', py: 8 }}>
      <Typography variant="h5" component="h1" gutterBottom>
        Something went wrong
      </Typography>
      <Typography color="text.secondary" sx={{ mb: 3 }}>
        {message}
      </Typography>
      <Button variant="contained" onClick={() => window.location.reload()}>
        Reload
      </Button>
    </Box>
  )
}
