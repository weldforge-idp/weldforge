import Box from '@mui/material/Box'
import Paper from '@mui/material/Paper'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Stack from '@mui/material/Stack'
import { DEFAULT_BRANDING } from '../theme/branding'

// Placeholder tenant-branded login. The real auth flow (submit, OIDC
// continuation via oidcReturnTo, verified/unverified badge, feature toggles)
// is WF-74/WF-75; this renders the branded shell so the scaffold is real.
export function LoginPage() {
  const b = DEFAULT_BRANDING
  return (
    <Box
      sx={{
        minHeight: '100vh',
        display: 'grid',
        placeItems: 'center',
        bgcolor: 'background.default',
        p: 2,
      }}
    >
      <Paper elevation={3} sx={{ p: 4, width: '100%', maxWidth: 400 }}>
        <Stack spacing={2}>
          {b.logoUrl ? (
            <Box component="img" src={b.logoUrl} alt={b.displayName} sx={{ height: 40, mx: 'auto' }} />
          ) : (
            <Typography variant="h5" component="h1" align="center">
              {b.displayName}
            </Typography>
          )}
          {b.tagline && (
            <Typography variant="body2" color="text.secondary" align="center">
              {b.tagline}
            </Typography>
          )}
          <TextField label="Email or username" fullWidth autoComplete="username" />
          <TextField label="Password" type="password" fullWidth autoComplete="current-password" />
          <Button variant="contained" size="large" disabled>
            {b.ctaLabel ?? 'Sign in'}
          </Button>
        </Stack>
      </Paper>
    </Box>
  )
}
