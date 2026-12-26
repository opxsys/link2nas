// Parity: every write action of the settings pages, through the interface, with
// its effect read back from the API. Throwaway instances only: it creates,
// changes and deletes.
//   node settings-actions.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { accountSteps } from './actions-account.mjs'
import { apiReader, apiWriter, checker } from './actions-kit.mjs'
import { launch, openSession, readEnv, signIn, t } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
mkdirSync(out, { recursive: true })
const env = readEnv(envFile)
const tag = `essai-${engine}`
const failures = []

const browser = await launch(engine)
const token = await signIn(env)

const get = apiReader(env, token)
const post = apiWriter(env, token)
const list = (body) => (Array.isArray(body) ? body : Object.values(body).find(Array.isArray) ?? [])
const named = async (path, name) => list(await get(path)).find((item) => item.name === name)
const until = checker(failures)

const session = await openSession(browser, env, { token })
const { page } = session
const dialog = page.locator('dialog[open]')
const button = (name, scope = page) => scope.getByRole('button', { name, exact: true })
const action = (key, name) => button(`${t(key)} ${name}`)
const submit = () => dialog.locator('button[type="submit"]').click()
const explained = () => page.locator('main details summary').filter({ hasText: t('techDetail') })
const open = (section) => session.goto(`/settings?section=${section}`)

async function remove(label, name, path, confirm) {
  await action('delete', name).click()
  await button(confirm, dialog).click()
  await until(`${label} deleted`, async () => !await named(path, name))
}

async function providers() {
  const path = '/api/v2/providers'
  await open('providers')
  await button(t('addProvider')).first().click()
  await dialog.locator('#prov-name').fill(tag)
  await dialog.locator('#prov-apikey').fill('fictif')
  await submit()
  await until('provider added', async () => !!await named(path, tag))
  // An expiry date, as a successful test would have stored it: no save may lose it.
  const expiry = '2027-01-31T00:00:00+00:00'
  const added = await named(path, tag)
  await post(path, { provider_config_id: added.id, provider_type: added.provider_type, name: tag, account_expires_at: expiry })
  await open('providers')
  const kept = async (found) => (await named(path, found))?.account_expires_at === expiry
  const name = `${tag} bis`
  await action('titleEdit', tag).click()
  await dialog.locator('#prov-name').fill(name)
  await submit()
  await until('provider renamed, expiry kept', () => kept(name))
  await action('titleDisable', name).click()
  await until('provider disabled, name and expiry kept', async () => (await named(path, name))?.is_enabled === false && await kept(name))
  await action('titleEnable', name).click()
  await until('provider enabled, name and expiry kept', async () => (await named(path, name))?.is_enabled === true && await kept(name))
  const before = list(await get(path)).find((item) => item.is_default)?.name
  await action('setAsDefault', name).click()
  await until('provider made default, name and expiry kept', async () => (await named(path, name))?.is_default === true && await kept(name))
  await action('testConnection', name).click()
  await until('provider test failure explained', async () => await explained().count() > 0)
  if (before) {
    await action('setAsDefault', before).click()
    await until('former default restored', async () => (await named(path, before))?.is_default === true)
  }
  await remove('provider', name, path, t('deleteProvider'))
}

async function destinations() {
  const path = '/api/v2/destinations'
  await open('destinations')
  for (const type of ['local', 'synology']) {
    const first = `${tag} ${type}`
    await button(t('addDestination')).first().click()
    await dialog.locator('#dest-name').fill(first)
    await dialog.locator('#dest-type').selectOption(type)
    if (type === 'synology') {
      await dialog.locator('#dest-url').fill('http://127.0.0.1:9')
      await dialog.locator('#dest-user').fill('fictif')
      await dialog.locator('#dest-pw').fill('fictif')
    }
    await submit()
    await until(`${type} destination added`, async () => !!await named(path, first))
    const name = `${first} bis`
    await action('titleEdit', first).click()
    await dialog.locator('#dest-name').fill(name)
    await submit()
    await until(`${type} destination renamed`, async () => !!await named(path, name))
    await action('testConnection', name).click()
    await until(`${type} destination test answered`, async () => (type === 'local'
      ? await page.getByText(t('destTestOk'), { exact: true }).count() > 0
      : await page.getByText(t('testing'), { exact: true }).count() === 0
        && await action('testConnection', name).isEnabled()))
    await remove(`${type} destination`, name, path, t('deleteDestination'))
  }
}

async function apiKeys() {
  const path = '/api/v2/me/api-keys'
  await open('api-keys')
  await button(t('createKey')).first().click()
  await dialog.locator('#key-name').fill(tag)
  await submit()
  await until('key created and shown', async () => !!await named(path, tag)
    && await page.getByText(t('newKeyTitle'), { exact: true }).count() === 1)
  await button(t('dismiss')).first().click()
  await until('key not shown again', async () => !await page.getByText(t('newKeyTitle'), { exact: true }).count())
  await action('btnRevoke', tag).click()
  await button(t('yes')).click()
  await until('key revoked', async () => (await named(path, tag))?.is_active === false)
  await action('delete', tag).click()
  await button(t('yes')).click()
  await until('key deleted', async () => !await named(path, tag))
}

async function notifications() {
  const channels = '/api/v2/notifications/configs'
  const rules = '/api/v2/notifications/rules'
  await open('notifications')
  await button(t('addChannel')).first().click()
  await dialog.locator('input[id$="-name"]').fill(tag)
  await dialog.locator('select[id$="-ch"]').selectOption('gotify')
  await dialog.locator('input[id$="-gurl"]').fill('http://127.0.0.1:9')
  await dialog.locator('input[id$="-gtok"]').fill('fictif')
  await submit()
  await until('channel added', async () => !!await named(channels, tag))
  const channel = `${tag} bis`
  await action('titleEdit', tag).click()
  await dialog.locator('input[id$="-name"]').fill(channel)
  await submit()
  await until('channel renamed', async () => !!await named(channels, channel))
  await action('btnTest', channel).click()
  await until('channel test answered', async () => await action('btnTest', channel).isEnabled()
    && !await page.getByText(t('testing'), { exact: true }).count())

  const rule = `regle-${engine}`
  await button(t('addRule')).first().click()
  await dialog.locator('input[id$="-name"]').fill(rule)
  await dialog.locator('select[id$="-cfg"]').selectOption({ label: await dialog.locator('select[id$="-cfg"] option').filter({ hasText: channel }).textContent() })
  await submit()
  await until('rule added', async () => !!await named(rules, rule))
  await page.getByRole('checkbox', { name: `${t('toggleOn')}, ${rule}` }).click()
  await until('rule switched off', async () => (await named(rules, rule))?.is_enabled === false)
  const renamed = `${rule} bis`
  await action('titleEdit', rule).click()
  await dialog.locator('input[id$="-name"]').fill(renamed)
  await submit()
  await until('rule renamed', async () => !!await named(rules, renamed))
  await remove('rule', renamed, rules, t('delete'))
  await remove('channel', channel, channels, t('delete'))
}

async function space() {
  const path = '/api/v2/me/public-space'
  await open('space')
  const before = (await get(path)).file_count
  const cleanUp = button(t('cleanUp'))
  if (!before) return console.log('OK space already empty: nothing to clean')
  await cleanUp.click()
  await button(t('cleanUpBtn'), dialog).click()
  await until(`space cleaned (${before} file)`, async () => (await get(path)).file_count === 0)
}

async function prowlarr() {
  const path = '/api/v2/me/prowlarr'
  await open('prowlarr')
  const form = page.locator('form:has(#prowlarr-api-url)')
  const enabled = form.locator('input[type="checkbox"]').first()
  await enabled.check()
  await page.locator('#prowlarr-api-url').fill('http://127.0.0.1:9')
  await page.locator('#prowlarr-api-key').fill('fictif')
  await button(t('saveChanges'), form).click()
  await until('personal Prowlarr saved', async () => JSON.stringify(await get(path)).includes('127.0.0.1:9'))
  await button(t('prowlarrApiTestConnection'), form).click()
  await until('Prowlarr test failure explained', async () => await explained().count() > 0)
  await enabled.uncheck()
  await button(t('saveChanges'), form).click()
  await page.getByRole('tab', { name: t('prowlarrTabSend') }).click()
  await until('send guide shown', async () => !await page.locator('#prowlarr-api-url').count())
}

const own = accountSteps({ env, tag, get, until, session, button, open })
for (const step of [providers, destinations, apiKeys, notifications, ...own, space, prowlarr]) {
  try {
    await step()
  } catch (error) {
    failures.push(`${step.name}: ${error.message.split('\n')[0]}`)
    console.log('KO', step.name, error.message.split('\n').slice(0, 6).join(' | '))
    await page.screenshot({ path: join(out, `${engine}-${step.name}.png`) }).catch(() => {})
  }
}
if (session.errors.length) failures.push(`script errors: ${session.errors.join(' | ')}`)
await session.close()
await browser.close()
console.log(failures.length ? `${failures.length} failures\n${failures.join('\n')}` : `${engine}: settings actions pass`)
process.exit(failures.length ? 1 : 0)
