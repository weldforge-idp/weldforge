import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'

const authState = { bootstrapped: true, isAuthenticated: false }
vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => authState,
}))
// No OIDC continuation stashed in these tests.
vi.mock('../auth/oidcContinuation', () => ({ takeOidcContinuation: () => null }))

import { RequireAuth } from './RequireAuth'

function renderAt() {
  return render(
    <MemoryRouter initialEntries={['/app']}>
      <Routes>
        <Route
          path="/app"
          element={
            <RequireAuth>
              <div>secret content</div>
            </RequireAuth>
          }
        />
        <Route path="/login" element={<div>login page</div>} />
      </Routes>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  authState.bootstrapped = true
  authState.isAuthenticated = false
})

describe('RequireAuth', () => {
  it('redirects a signed-out user to /login (401, not a permissions error)', () => {
    authState.isAuthenticated = false
    renderAt()
    expect(screen.getByText('login page')).toBeInTheDocument()
    expect(screen.queryByText('secret content')).toBeNull()
  })

  it('renders the protected content for an authenticated user', () => {
    authState.isAuthenticated = true
    renderAt()
    expect(screen.getByText('secret content')).toBeInTheDocument()
  })

  it('shows a loading state until cold-load bootstrap finishes', () => {
    authState.bootstrapped = false
    renderAt()
    expect(screen.getByLabelText('Loading')).toBeInTheDocument()
    expect(screen.queryByText('login page')).toBeNull()
    expect(screen.queryByText('secret content')).toBeNull()
  })
})
