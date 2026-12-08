import { render, screen } from '@testing-library/react'
import { ThemeProvider } from '@mui/material/styles'
import { describe, it, expect } from 'vitest'
import { DataTable, type Column } from './DataTable'
import { buildTheme } from '../theme/theme'

interface Row {
  id: string
  name: string
}
const columns: Column<Row>[] = [
  { key: 'name', header: 'Name', render: (r) => r.name },
  { key: 'id', header: 'ID', render: (r) => r.id },
]

function renderTable(props: Partial<Parameters<typeof DataTable<Row>>[0]> = {}) {
  return render(
    <ThemeProvider theme={buildTheme()}>
      <DataTable<Row> columns={columns} rows={[]} getRowId={(r) => r.id} {...props} />
    </ThemeProvider>,
  )
}

describe('DataTable', () => {
  it('renders headers and a row per item', () => {
    renderTable({ rows: [{ id: '1', name: 'Acme' }, { id: '2', name: 'Globex' }] })
    expect(screen.getByText('Name')).toBeInTheDocument()
    expect(screen.getByText('Acme')).toBeInTheDocument()
    expect(screen.getByText('Globex')).toBeInTheDocument()
  })

  it('shows the loading spinner and no rows while loading', () => {
    renderTable({ loading: true, rows: [{ id: '1', name: 'Acme' }] })
    expect(screen.getByLabelText('Loading')).toBeInTheDocument()
    expect(screen.queryByText('Acme')).toBeNull()
  })

  it('shows the error as an alert', () => {
    renderTable({ error: 'Boom' })
    expect(screen.getByRole('alert')).toHaveTextContent('Boom')
  })

  it('shows the empty state when there are no rows', () => {
    renderTable({ empty: 'No tenants yet.' })
    expect(screen.getByText('No tenants yet.')).toBeInTheDocument()
  })
})
