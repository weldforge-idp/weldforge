import { Link as RouterLink } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Button from '@mui/material/Button'

/**
 * 403 — a valid session without permission for this action. Deliberately
 * distinct from the sign-in redirect a 401 triggers: a signed-in user who
 * hits a tenant or role they cannot administer is told so, not bounced to the
 * login page as if their session had expired.
 */
export function ForbiddenPage({ detail }: { detail?: string | null }) {
  return (
    <Box sx={{ textAlign: 'center', py: 8 }}>
      <Typography variant="h3" component="h1" gutterBottom>
        403
      </Typography>
      <Typography variant="h6" gutterBottom>
        You don&apos;t have permission to do that
      </Typography>
      <Typography color="text.secondary" sx={{ mb: 3 }}>
        {detail ||
          'Your account is signed in but is not allowed to view this resource or act in this tenant.'}
      </Typography>
      <Button component={RouterLink} to="/" variant="contained">
        Back to dashboard
      </Button>
    </Box>
  )
}
