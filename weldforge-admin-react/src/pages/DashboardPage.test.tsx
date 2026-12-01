import { render, screen } from '@testing-library/react'
import { ThemeProvider } from '@mui/material/styles'
import { describe, it, expect } from 'vitest'
import { DashboardPage } from './DashboardPage'
import { buildTheme } from '../theme/theme'

describe('DashboardPage', () => {
  it('renders the admin shell and the migration list', () => {
    render(
      <ThemeProvider theme={buildTheme()}>
        <DashboardPage />
      </ThemeProvider>,
    )
    expect(screen.getByRole('heading', { name: 'WeldForge Admin' })).toBeInTheDocument()
    expect(screen.getByText('Migration in progress')).toBeInTheDocument()
    expect(screen.getByText('Tenants')).toBeInTheDocument()
  })
})
