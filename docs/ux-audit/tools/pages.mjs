// Every screen of the application, and every window with the button that opens it.
import { t } from './session.mjs'

const SETTINGS = ['account', 'providers', 'destinations', 'api-keys', 'notifications', 'prowlarr', 'accessibility', 'space', 'magnet']
export const ADMIN = ['overview', 'general', 'users', 'announcements', 'emails', 'security', 'timeouts', 'runtime',
  'notifications', 'cleanup', 'system-events', 'maintenance', 'sso', 'identity-proxy', 'prowlarr']

export const PUBLIC = [
  { name: 'login', path: '/login' },
  { name: 'reset-password', path: '/reset-password?token=demo' },
  { name: 'invite', path: '/invite?token=demo' },
  { name: 'verify-email', path: '/verify-email?token=demo' },
  { name: 'magic-login', path: '/magic-login?token=demo' },
]

async function selectFailedJob(page) {
  await page.getByText('lot60').first().click()
  await page.waitForTimeout(300)
}

export const PRIVATE = [
  { name: 'dashboard', path: '/dashboard' },
  { name: 'jobs', path: '/jobs' },
  { name: 'jobs-detail', path: '/jobs', prepare: selectFailedJob },
  { name: 'jobs-new', path: '/jobs/new' },
  { name: 'magnet', path: '/magnet' },
  {
    name: 'prowlarr',
    path: '/prowlarr',
    async prepare(page) {
      const box = page.locator('input[type="search"], input[placeholder]').first()
      await box.fill('debian')
      await box.press('Enter')
      await page.waitForTimeout(1200)
    },
  },
  { name: 'announcements', path: '/announcements' },
  { name: 'notifications', path: '/notifications' },
  { name: 'maintenance', path: '/maintenance' },
  { name: 'not-found', path: '/adresse-inconnue' },
  ...SETTINGS.map((id) => ({ name: `settings-${id}`, path: `/settings?section=${id}` })),
  ...ADMIN.map((id) => ({ name: `admin-${id}`, path: `/admin?section=${id}` })),
]

const button = (key) => (page) => page.getByRole('button', { name: t(key), exact: true }).first()
const deleteRow = (index) => (page) => page.locator(`button[aria-label^="${t('delete')} "]`).nth(index)

const userActions = (page) => page.getByRole('button', { name: new RegExp(`^${t('colActions')}\\s?:`) }).last()

export const WINDOWS = [
  { name: 'menu', path: '/dashboard', opener: (page) => page.locator('button[data-menu]') },
  { name: 'account', path: '/dashboard', opener: (page) => page.locator('button[data-account]') },
  { name: 'job-delete', path: '/jobs', prepare: selectFailedJob, opener: button('delete') },
  { name: 'provider-add', path: '/settings?section=providers', opener: button('addProvider') },
  { name: 'provider-delete', path: '/settings?section=providers', opener: deleteRow(0) },
  { name: 'destination-add', path: '/settings?section=destinations', opener: button('addDestination') },
  { name: 'destination-delete', path: '/settings?section=destinations', opener: deleteRow(0) },
  { name: 'key-create', path: '/settings?section=api-keys', opener: button('createKey') },
  { name: 'channel-add', path: '/settings?section=notifications', opener: button('addChannel') },
  { name: 'rule-add', path: '/settings?section=notifications', opener: button('addRule') },
  { name: 'channel-delete', path: '/settings?section=notifications', opener: deleteRow(0) },
  { name: 'space-cleanup', path: '/settings?section=space', opener: button('cleanUp') },
  { name: 'user-actions', path: '/admin?section=users', opener: userActions },
  {
    name: 'user-delete',
    path: '/admin?section=users',
    async prepare(page) {
      await userActions(page).click()
    },
    opener: (page) => page.getByRole('dialog').getByRole('button', { name: t('adminDeleteUserTip') }),
    // Its opener leaves with the window of actions: the focus goes back to the row.
    returnsTo: userActions,
  },
  { name: 'sso-add', path: '/admin?section=sso', opener: button('adminSsoAddProvider') },
  { name: 'sso-delete', path: '/admin?section=sso', opener: (page) => page.getByRole('button', { name: new RegExp(`^${t('delete')}`) }).first() },
]
