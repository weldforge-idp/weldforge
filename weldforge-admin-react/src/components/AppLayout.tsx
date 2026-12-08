import { useState, type MouseEvent } from 'react'
import { Link as RouterLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import AppBar from '@mui/material/AppBar'
import Toolbar from '@mui/material/Toolbar'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Container from '@mui/material/Container'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Button from '@mui/material/Button'
import Menu from '@mui/material/Menu'
import MenuItem from '@mui/material/MenuItem'
import Avatar from '@mui/material/Avatar'
import { useAuth } from '../auth/AuthProvider'
import { ActingTenantProvider } from '../auth/actingTenant'
import { TenantPicker } from './TenantPicker'

/** Primary nav sections. Screens light up as each migrates (WF-77…WF-83); the
 *  shell routes to a placeholder until then so no nav link dead-ends. */
export const NAV_SECTIONS: { label: string; path: string }[] = [
  { label: 'Dashboard', path: '/' },
  { label: 'Tenants', path: '/tenants' },
  { label: 'Users', path: '/users' },
  { label: 'Roles', path: '/roles' },
  { label: 'Service accounts', path: '/service-accounts' },
  { label: 'Audit', path: '/audit' },
  { label: 'Security', path: '/security' },
  { label: 'Providers', path: '/providers' },
]

function currentTab(pathname: string): string {
  // Longest matching section path wins, so /users/123 highlights Users.
  const match = NAV_SECTIONS.filter(
    (s) => pathname === s.path || (s.path !== '/' && pathname.startsWith(s.path)),
  ).sort((a, b) => b.path.length - a.path.length)[0]
  return match?.path ?? '/'
}

function UserMenu() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [anchor, setAnchor] = useState<HTMLElement | null>(null)
  const label = (user?.email as string) || (user?.name as string) || 'Account'

  async function onLogout() {
    setAnchor(null)
    await logout()
    navigate('/login', { replace: true })
  }

  return (
    <>
      <Button
        color="inherit"
        onClick={(e: MouseEvent<HTMLButtonElement>) => setAnchor(e.currentTarget)}
        startIcon={<Avatar sx={{ width: 24, height: 24, fontSize: 13 }}>{label[0]?.toUpperCase()}</Avatar>}
        aria-label="Account menu"
      >
        {label}
      </Button>
      <Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)}>
        <MenuItem onClick={onLogout}>Sign out</MenuItem>
      </Menu>
    </>
  )
}

/**
 * The authenticated application shell: top bar (brand, tenant picker, account
 * menu), primary nav, and the routed page in `Outlet`. Wraps the tree in
 * ActingTenantProvider so the tenant picker and the API client's outgoing
 * selector share one source of truth.
 */
export function AppLayout() {
  const location = useLocation()
  const value = currentTab(location.pathname)

  return (
    <ActingTenantProvider>
      <Box sx={{ minHeight: '100vh', bgcolor: 'background.default' }}>
        <AppBar position="static">
          <Toolbar sx={{ gap: 2 }}>
            <Typography
              variant="h6"
              component={RouterLink}
              to="/"
              sx={{ color: 'inherit', textDecoration: 'none', flexShrink: 0 }}
            >
              WeldForge Admin
            </Typography>
            <Box sx={{ flexGrow: 1 }} />
            <TenantPicker />
            <UserMenu />
          </Toolbar>
          <Tabs
            value={value}
            variant="scrollable"
            scrollButtons="auto"
            textColor="inherit"
            sx={{ px: 2, bgcolor: 'primary.dark' }}
          >
            {NAV_SECTIONS.map((s) => (
              <Tab key={s.path} label={s.label} value={s.path} component={RouterLink} to={s.path} />
            ))}
          </Tabs>
        </AppBar>
        <Container maxWidth="lg" sx={{ py: 4 }}>
          <Outlet />
        </Container>
      </Box>
    </ActingTenantProvider>
  )
}
