import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Chip from '@mui/material/Chip'

/**
 * Stand-in for a nav section whose screen has not migrated yet, so the shell's
 * nav never dead-ends on a 404. Replaced by the real screen as each story
 * (WF-77…WF-83) lands.
 */
export function PlaceholderPage({ title, story }: { title: string; story: string }) {
  return (
    <Box sx={{ py: 6, textAlign: 'center' }}>
      <Typography variant="h5" component="h1" gutterBottom>
        {title}
      </Typography>
      <Typography color="text.secondary" sx={{ mb: 2 }}>
        This screen is being migrated to React.
      </Typography>
      <Chip label={story} size="small" />
    </Box>
  )
}
