import { useState } from 'react'
import Box from '@mui/material/Box'
import TextField from '@mui/material/TextField'
import InputAdornment from '@mui/material/InputAdornment'
import Tooltip from '@mui/material/Tooltip'
import IconButton from '@mui/material/IconButton'
import ClearIcon from '@mui/icons-material/Clear'
import { useActingTenant } from '../auth/actingTenant'

/**
 * Super-admin tenant selector. Holds the slug that admin calls act in,
 * stamped as X-WF-Tenant by the API client. Rendered only for a super-admin
 * (canPick); for everyone else admin calls act in the JWT's home tenant and
 * there is nothing to pick.
 *
 * This is the shell-level control — a validated slug entry. The richer picker
 * backed by the admin's tenant list arrives with the Tenants screen (WF-77);
 * the acting-tenant contract (one selector, server refuses, never falls back)
 * is identical either way.
 */
export function TenantPicker() {
  const { activeTenantSlug, canPick, setActingTenant, clear } = useActingTenant()
  const [draft, setDraft] = useState(activeTenantSlug ?? '')

  if (!canPick) return null

  function commit() {
    const v = draft.trim().toLowerCase()
    if (v) setActingTenant(v)
    else clear()
  }

  return (
    <Box sx={{ minWidth: 200 }}>
      <TextField
        size="small"
        label="Acting tenant"
        placeholder="home tenant"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === 'Enter') commit()
        }}
        slotProps={{
          input: {
            endAdornment: activeTenantSlug ? (
              <InputAdornment position="end">
                <Tooltip title="Reset to home tenant">
                  <IconButton
                    size="small"
                    aria-label="Reset to home tenant"
                    onClick={() => {
                      setDraft('')
                      clear()
                    }}
                  >
                    <ClearIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              </InputAdornment>
            ) : undefined,
          },
        }}
      />
    </Box>
  )
}
