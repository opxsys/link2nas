// Parity: the write actions of the administration, notifications and
// announcements, through the interface, with their effect read back from the
// API. Throwaway instances only: it creates, changes and deletes.
//   node admin-actions.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { apiReader, checker } from './actions-kit.mjs'
import { configSteps } from './actions-admin-config.mjs'
import { launch, openSession, readEnv, signIn, t } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
mkdirSync(out, { recursive: true })
const env = readEnv(envFile)
const tag = `essai-${engine}`
const failures = []

const browser = await launch(engine)
const token = await signIn(env)
const get = apiReader(env, token)
const list = (body) => (Array.isArray(body) ? body : Object.values(body).find(Array.isArray) ?? [])
const until = checker(failures)

const session = await openSession(browser, env, { token })
const { page } = session
const dialog = page.locator('dialog[open]')
const button = (name, scope = page) => scope.getByRole('button', { name, exact: true })
const submitOf = (field) => page.locator('form').filter({ has: page.locator(field) }).locator('button[type="submit"]').first()
const admin = (section) => session.goto(`/admin?section=${section}`)
const kit = { env, tag, get, list, until, session, page, dialog, button, submitOf, admin }

const email = `${tag}@exemple.test`
const user = async () => list(await get('/api/v2/admin/users')).find((u) => u.email === email)
const actions = async (name, key) => {
  await button(`${t('colActions')} : ${name}`).click()
  await button(t(key), dialog).click()
}
const shownLink = () => page.getByRole('status').filter({ hasText: /token=/ })

async function users() {
  await admin('users')
  await button(t('adminCreateUser')).click()
  await page.locator('#cu-email').fill(email)
  await page.locator('#cu-name').fill(tag)
  await page.getByText(t('adminSetPasswordNow'), { exact: true }).click()
  await page.locator('#cu-pw').fill('Essai-Demo-2026!x')
  await submitOf('#cu-email').click()
  await until('account created', async () => Boolean(await user()))

  await admin('users')
  await button(`${t('adminEditUser')} : ${tag}`).click()
  await page.locator('#eu-name').fill(`${tag} modifié`)
  await submitOf('#eu-name').click()
  await until('account renamed', async () => (await user()).display_name === `${tag} modifié`)

  const name = `${tag} modifié`
  await admin('users')
  if ((await user()).email_verified === false) {
    await actions(name, 'adminMarkEmailVerifiedTip')
    await until('e-mail marked verified', async () => (await user()).email_verified)
  }
  await actions(name, 'adminDisableAccount')
  await until('account disabled', async () => (await user()).is_active === false)
  await actions(name, 'adminEnableAccount')
  await until('account enabled', async () => (await user()).is_active === true)
  for (const key of ['adminCopyInvitationLink', 'adminCopyResetLink']) {
    await admin('users')
    await actions(name, key)
    await until(`${key}: link shown`, async () => await shownLink().count() > 0)
  }
  await admin('users')
  await actions(name, 'adminDeleteUserTip')
  await button(t('adminDeleteUserTitle'), dialog).click()
  await until('account deleted', async () => !await user())
}

async function announcements() {
  const found = async (title) => list(await get('/api/v2/admin/announcements')).find((a) => a.title === title)
  const system = async () => (await get('/api/v2/admin/announcements/settings')).enabled

  await admin('announcements')
  const toggle = page.getByRole('switch')
  await toggle.click()
  await until('announcement system off', async () => await system() === false)
  await toggle.click()
  await until('announcement system on', async () => await system() === true)

  await button(t('adminNewAnnouncement')).click()
  await page.locator('#ann-title').fill(tag)
  await page.locator('#ann-body').fill('Première ligne.\nSeconde ligne, pour la page des annonces.')
  await page.locator('input[type="checkbox"][id^="ann-require"]').check()
  await submitOf('#ann-title').click()
  await until('announcement created', async () => Boolean(await found(tag)))

  // Read by its user: the whole text, then read and acknowledged.
  await session.goto('/announcements')
  const item = page.locator('main li').filter({ hasText: tag })
  await until('whole text readable', async () => (await item.innerText()).includes('Seconde ligne, pour la page des annonces.'))
  const mine = async () => list(await get('/api/v2/announcements')).find((a) => a.title === tag).user_status
  await button(t('annMarkRead'), item).click()
  await until('marked read', async () => Boolean((await mine()).read_at))
  await button(t('annAcknowledge'), item).click()
  await until('acknowledged', async () => Boolean((await mine()).acknowledged_at))

  await admin('announcements')
  await button(`${t('adminEditShort')} : ${tag}`).click()
  await page.locator('#ann-title').fill(`${tag} modifié`)
  await submitOf('#ann-title').click()
  await until('announcement edited', async () => Boolean(await found(`${tag} modifié`)))
  await admin('announcements')
  await button(`${t('adminAnnTracking')} : ${tag} modifié`).click()
  await until('tracking shown', async () => (await page.locator('main').innerText()).includes(env.ADMIN_EMAIL))
  await admin('announcements')
  await button(`${t('delete')} : ${tag} modifié`).click()
  await button(t('delete'), page.getByRole('group', { name: t('adminAnnDeleteConfirm') })).click()
  await until('announcement deleted', async () => !await found(`${tag} modifié`))
}

for (const [name, step] of [['users', users], ['announcements', announcements], ...configSteps(kit)]) {
  try {
    await step()
  } catch (error) {
    failures.push(`${name}: ${error.message.split('\n')[0]}`)
    console.log('KO', name, error.message.split('\n')[0])
    await page.screenshot({ path: join(out, `${engine}-${name}.png`) })
  }
}
if (session.errors.length) failures.push(`script errors: ${session.errors.join(' | ')}`)
await browser.close()
console.log(failures.length ? `${failures.length} failures: ${failures.join(' ; ')}` : `${engine}: all actions passed`)
process.exit(failures.length ? 1 : 0)
