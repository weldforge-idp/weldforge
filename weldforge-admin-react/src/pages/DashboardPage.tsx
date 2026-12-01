import AppBar from '@mui/material/AppBar'
import Toolbar from '@mui/material/Toolbar'
import Typography from '@mui/material/Typography'
import Container from '@mui/material/Container'
import Box from '@mui/material/Box'
import Chip from '@mui/material/Chip'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'

// Features to migrate from the Angular portal, with their status. This shell
// is replaced by the real app shell + nav in WF-76; it exists so the scaffold
// renders something real and the CI build has a page to compile.
const FEATURES: { name: string; story: string; done: boolean }[] = [
  { name: 'Auth & session core', story: 'WF-74', done: false },
  { name: 'Tenant-branded auth pages', story: 'WF-75', done: false },
  { name: 'App shell + shared UI', story: 'WF-76', done: false },
  { name: 'Tenants', story: 'WF-77', done: false },
  { name: 'Users', story: 'WF-78', done: false },
  { name: 'Roles + group-role mappings', story: 'WF-79', done: false },
  { name: 'Service accounts', story: 'WF-80', done: false },
  { name: 'Audit', story: 'WF-81', done: false },
  { name: 'Security / MFA', story: 'WF-82', done: false },
  { name: 'Provider framework screens', story: 'WF-83', done: false },
]

export function DashboardPage() {
  return (
    <Box sx={{ minHeight: '100vh', bgcolor: 'background.default' }}>
      <AppBar position="static">
        <Toolbar>
          <Typography variant="h6" component="h1" sx={{ flexGrow: 1 }}>
            WeldForge Admin
          </Typography>
          <Chip label="React + Vite" color="secondary" size="small" />
        </Toolbar>
      </AppBar>
      <Container maxWidth="md" sx={{ py: 4 }}>
        <Typography variant="h5" component="h2" gutterBottom>
          Migration in progress
        </Typography>
        <Typography variant="body1" color="text.secondary" paragraph>
          The admin portal is moving from Angular to React + Vite + MUI (epic
          WF-72). Screens light up here as each story lands.
        </Typography>
        <List>
          {FEATURES.map((f) => (
            <ListItem
              key={f.story}
              secondaryAction={
                <Chip
                  label={f.done ? 'Done' : 'Planned'}
                  color={f.done ? 'success' : 'default'}
                  size="small"
                />
              }
            >
              <ListItemText primary={f.name} secondary={f.story} />
            </ListItem>
          ))}
        </List>
      </Container>
    </Box>
  )
}
