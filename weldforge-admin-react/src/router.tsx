import { createBrowserRouter } from 'react-router-dom'
import { DashboardPage } from './pages/DashboardPage'
import { LoginPage } from './pages/LoginPage'
import { NotFoundPage } from './pages/NotFoundPage'

// Route table. Feature routes (tenants, users, roles, …) are added as each
// screen migrates (WF-77…WF-83). Guards (auth, 401->login) land in WF-74/76.
export const router = createBrowserRouter([
  { path: '/', element: <DashboardPage /> },
  { path: '/login', element: <LoginPage /> },
  { path: '*', element: <NotFoundPage /> },
])
