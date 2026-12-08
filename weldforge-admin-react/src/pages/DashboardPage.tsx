import Typography from '@mui/material/Typography'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import Chip from '@mui/material/Chip'
import Paper from '@mui/material/Paper'

// Features to migrate from the Angular portal, with their status. The app
// chrome (nav, tenant picker, account menu) is the AppLayout shell (WF-76);
// this page is the dashboard content it hosts.
const FEATURES: { name: string; story: string; done: boolean }[] = [
  { name: 'Auth & session core', story: 'WF-74', done: true },
  { name: 'Tenant-branded auth pages', story: 'WF-75', done: true },
  { name: 'App shell + shared UI', story: 'WF-76', done: true },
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
    <>
      <Typography variant="h5" component="h1" gutterBottom>
        Migration in progress
      </Typography>
      <Typography variant="body1" color="text.secondary" paragraph>
        The admin portal is moving from Angular to React + Vite + MUI (epic WF-72). Screens light up
        here as each story lands.
      </Typography>
      <Paper variant="outlined">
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
      </Paper>
    </>
  )
}
