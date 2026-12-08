import type { ReactNode } from 'react'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Paper from '@mui/material/Paper'
import Box from '@mui/material/Box'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'

export interface Column<T> {
  /** Stable key for the column (also the default header text source). */
  key: string
  header: ReactNode
  /** Cell renderer. Kept explicit (no keyof magic) so a column can derive or
   *  format freely and TypeScript checks the row type at the call site. */
  render: (row: T) => ReactNode
  align?: 'left' | 'right' | 'center'
  width?: number | string
}

export interface DataTableProps<T> {
  columns: Column<T>[]
  rows: T[]
  getRowId: (row: T) => string
  loading?: boolean
  error?: string | null
  /** Shown when there are no rows and no error. */
  empty?: ReactNode
  onRowClick?: (row: T) => void
}

/**
 * The shared admin data-table. One consistent pattern for the loading, error,
 * empty and populated states so every migrated list screen (tenants, users,
 * roles, …) looks and behaves the same. Generic over the row type; columns
 * render cells explicitly.
 */
export function DataTable<T>({
  columns,
  rows,
  getRowId,
  loading = false,
  error = null,
  empty = 'Nothing to show.',
  onRowClick,
}: DataTableProps<T>) {
  const colCount = columns.length

  return (
    <TableContainer component={Paper} variant="outlined">
      <Table size="small">
        <TableHead>
          <TableRow>
            {columns.map((c) => (
              <TableCell key={c.key} align={c.align} sx={c.width ? { width: c.width } : undefined}>
                {c.header}
              </TableCell>
            ))}
          </TableRow>
        </TableHead>
        <TableBody>
          {loading && (
            <TableRow>
              <TableCell colSpan={colCount}>
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
                  <CircularProgress size={28} aria-label="Loading" />
                </Box>
              </TableCell>
            </TableRow>
          )}

          {!loading && error && (
            <TableRow>
              <TableCell colSpan={colCount}>
                <Typography color="error" sx={{ py: 3, textAlign: 'center' }} role="alert">
                  {error}
                </Typography>
              </TableCell>
            </TableRow>
          )}

          {!loading && !error && rows.length === 0 && (
            <TableRow>
              <TableCell colSpan={colCount}>
                <Typography color="text.secondary" sx={{ py: 3, textAlign: 'center' }}>
                  {empty}
                </Typography>
              </TableCell>
            </TableRow>
          )}

          {!loading &&
            !error &&
            rows.map((row) => (
              <TableRow
                key={getRowId(row)}
                hover={!!onRowClick}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                sx={onRowClick ? { cursor: 'pointer' } : undefined}
              >
                {columns.map((c) => (
                  <TableCell key={c.key} align={c.align}>
                    {c.render(row)}
                  </TableCell>
                ))}
              </TableRow>
            ))}
        </TableBody>
      </Table>
    </TableContainer>
  )
}
