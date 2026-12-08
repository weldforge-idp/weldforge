import { createBrowserRouter } from 'react-router-dom'
import { AppLayout } from './components/AppLayout'
import { RequireAuth } from './components/RequireAuth'
import { RouteError } from './components/RouteError'
import { DashboardPage } from './pages/DashboardPage'
import { PlaceholderPage } from './pages/PlaceholderPage'
import { ForbiddenPage } from './pages/ForbiddenPage'
import { LoginPage } from './pages/auth/LoginPage'
import { RegisterPage } from './pages/auth/RegisterPage'
import { ForgotPasswordPage } from './pages/auth/ForgotPasswordPage'
import { ResetPasswordPage } from './pages/auth/ResetPasswordPage'
import { VerifyEmailPage } from './pages/auth/VerifyEmailPage'
import { NotFoundPage } from './pages/NotFoundPage'

// Nav sections not yet migrated render a placeholder so the shell never
// dead-ends; each is replaced by its real screen as the story lands.
const PLACEHOLDERS: { path: string; title: string; story: string }[] = [
  { path: 'tenants', title: 'Tenants', story: 'WF-77' },
  { path: 'users', title: 'Users', story: 'WF-78' },
  { path: 'roles', title: 'Roles', story: 'WF-79' },
  { path: 'service-accounts', title: 'Service accounts', story: 'WF-80' },
  { path: 'audit', title: 'Audit', story: 'WF-81' },
  { path: 'security', title: 'Security', story: 'WF-82' },
  { path: 'providers', title: 'Providers', story: 'WF-83' },
]

// Route table. Public auth screens (WF-75) brand themselves from the host and
// serve at the tenant subdomains. The authenticated app lives behind
// RequireAuth + the AppLayout shell (WF-76); RouteError maps a 401 to re-login
// and a 403 to the forbidden page for everything under it.
export const router = createBrowserRouter([
  { path: '/login', element: <LoginPage /> },
  { path: '/register', element: <RegisterPage /> },
  { path: '/forgot-password', element: <ForgotPasswordPage /> },
  { path: '/reset-password', element: <ResetPasswordPage /> },
  { path: '/verify-email', element: <VerifyEmailPage /> },
  {
    element: (
      <RequireAuth>
        <AppLayout />
      </RequireAuth>
    ),
    errorElement: <RouteError />,
    children: [
      { index: true, element: <DashboardPage /> },
      { path: 'forbidden', element: <ForbiddenPage /> },
      ...PLACEHOLDERS.map((p) => ({
        path: p.path,
        element: <PlaceholderPage title={p.title} story={p.story} />,
      })),
    ],
  },
  { path: '*', element: <NotFoundPage /> },
])
