import { createTheme, type Theme } from '@mui/material/styles'
import { DEFAULT_BRANDING, type TenantBranding } from './branding'

// Build an MUI theme from a tenant's branding tokens. Only the tokens the
// tenant actually set are applied, so an unbranded tenant gets the WeldForge
// defaults. This is the single mapping point from branding -> look & feel.
export function buildTheme(
  branding: TenantBranding = DEFAULT_BRANDING,
  mode: 'light' | 'dark' = 'light',
): Theme {
  const b = { ...DEFAULT_BRANDING, ...branding }
  return createTheme({
    palette: {
      mode,
      primary: {
        main: b.primaryColor ?? '#3f51b5',
        ...(b.primaryDarkColor ? { dark: b.primaryDarkColor } : {}),
      },
      secondary: { main: b.accentColor ?? '#ff4081' },
      ...(b.bgColor
        ? { background: { default: b.bgColor, paper: b.bg2Color ?? b.bgColor } }
        : {}),
      ...(b.textColor ? { text: { primary: b.textColor } } : {}),
    },
    typography: {
      fontFamily: b.sansFont ?? 'Roboto, system-ui, sans-serif',
      h1: b.displayFont ? { fontFamily: b.displayFont } : undefined,
      h2: b.displayFont ? { fontFamily: b.displayFont } : undefined,
    },
    shape: { borderRadius: 8 },
  })
}
