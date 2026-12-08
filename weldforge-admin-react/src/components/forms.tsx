import type { FormEvent, ReactNode } from 'react'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'

/**
 * Shared form primitives for the admin screens. One look for every create/edit
 * form (tenants, users, roles, …): a titled panel, consistent field spacing,
 * an error banner, and a right-aligned action row. Thin wrappers over MUI so a
 * screen stays declarative and nothing re-invents layout.
 */

export interface FormPanelProps {
  title?: ReactNode
  description?: ReactNode
  onSubmit?: (e: FormEvent) => void
  children: ReactNode
  maxWidth?: number | string
}

export function FormPanel({ title, description, onSubmit, children, maxWidth = 560 }: FormPanelProps) {
  return (
    <Paper variant="outlined" sx={{ p: 3, maxWidth }}>
      <Stack component={onSubmit ? 'form' : 'div'} onSubmit={onSubmit} spacing={2.5}>
        {title && (
          <Typography variant="h6" component="h2">
            {title}
          </Typography>
        )}
        {description && (
          <Typography variant="body2" color="text.secondary">
            {description}
          </Typography>
        )}
        {children}
      </Stack>
    </Paper>
  )
}

export interface FieldTextProps {
  label: string
  value: string
  onChange: (value: string) => void
  type?: string
  required?: boolean
  disabled?: boolean
  autoComplete?: string
  error?: string | null
  helperText?: ReactNode
  multiline?: boolean
  rows?: number
}

export function FieldText({
  label,
  value,
  onChange,
  type = 'text',
  required,
  disabled,
  autoComplete,
  error,
  helperText,
  multiline,
  rows,
}: FieldTextProps) {
  return (
    <TextField
      label={label}
      type={type}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      required={required}
      disabled={disabled}
      autoComplete={autoComplete}
      error={!!error}
      helperText={error || helperText}
      multiline={multiline}
      rows={rows}
      fullWidth
    />
  )
}

/** Non-field error (submit failure), distinct from a field's own validation. */
export function FormError({ children }: { children?: ReactNode }) {
  if (!children) return null
  return (
    <Alert severity="error" role="alert">
      {children}
    </Alert>
  )
}

/** Right-aligned action row for a form's buttons. */
export function FormActions({ children }: { children: ReactNode }) {
  return (
    <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1.5, pt: 1 }}>{children}</Box>
  )
}
