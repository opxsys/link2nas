// Parity, the settings of the instance: each form saves, and what the server
// refuses is said in French. Run by admin-actions.mjs.
import { t } from './session.mjs'

export function configSteps({ tag, get, list, until, page, dialog, button, submitOf, admin, session }) {
  /** Writes a value, saves, reads it back, then puts the first one back. */
  async function roundTrip(section, field, value, path, read) {
    await admin(section)
    const before = await page.locator(field).inputValue()
    for (const next of [String(value), before]) {
      await page.locator(field).fill(next)
      await submitOf(field).click()
      await until(`${section}: ${field} = ${next || '(empty)'}`, async () => String(read(await get(path)) ?? '') === next)
      await admin(section)
    }
  }
  const settings = (name) => `/api/v2/admin/app-settings/${name}`
  const notice = async () => (await page.locator('main [role="status"], main [role="alert"]').allInnerTexts()).join(' ')

  async function forms() {
    await roundTrip('general', '#general-app-tagline', tag, settings('general'), (d) => d.app_tagline)
    await roundTrip('security', '#sec-pw-min-length', 11, settings('security'), (d) => d.password_policy.min_length)
    await roundTrip('timeouts', '#timeout-default_seconds', 45, '/api/v2/admin/timeouts/restart-cooldowns', (d) => d.default_seconds)
    await roundTrip('runtime', '#rt-disp-limit', 30, settings('runtime'), (d) => d.notifications.dispatcher.limit)
    await roundTrip('notifications', '#notification-event-max-age', 12, settings('notifications'), (d) => d.event_policy.max_age_hours)
  }

  async function services() {
    await admin('emails')
    await page.locator('#smtp-from-name').fill(tag)
    await submitOf('#smtp-from-name').click()
    await until('smtp sender saved', async () => (await get('/api/v2/admin/smtp-settings')).from_name === tag)

    await admin('emails')
    await button(t('adminEmailTabTemplates')).or(page.getByRole('tab', { name: t('adminEmailTabTemplates') })).first().click()
    await page.locator('#tpl-subject').fill(`${tag} {{app_name}}`)
    await submitOf('#tpl-subject').click()
    await until('template saved', async () => (await notice()).length > 0)
    await button(t('adminTplPreviewTitle')).click()
    await until('template previewed', async () => (await page.locator('main').innerText()).includes(`${tag} `))
    await button(t('adminTplResetBtn')).click()
    await button(t('adminTplConfirmReset')).click()
    await until('template reset', async () => !(await page.locator('#tpl-subject').inputValue()).includes(tag))

    await admin('prowlarr')
    await page.locator('#admin-prowlarr-label').fill(tag)
    await submitOf('#admin-prowlarr-label').click()
    await until('prowlarr label saved', async () => Object.values(await get('/api/v2/admin/prowlarr')).includes(tag))

    await admin('identity-proxy')
    await page.locator('#ip-label').fill(tag)
    await button(t('saveChanges')).click()
    await until('incomplete proxy refused in French', async () => /[éè]/.test(await notice()))
    await page.locator('#ip-team-domain').fill('equipe.invalid')
    await page.locator('#ip-audience').fill('audience-de-demonstration')
    await button(t('saveChanges')).click()
    await until('identity proxy label saved', async () => JSON.stringify(await get('/api/v2/admin/identity-proxy/config')).includes(tag))
    await button(t('testConnection')).click()
    await until('identity proxy test answered', async () => (await notice()).length > 0)

    await admin('security')
    await button(t('adminSecViewLimits')).click()
    await button(t('adminAAResetAll')).click()
    await until('counters reset', async () => (await page.locator('main').innerText()).includes(t('adminAAAllReset')))
  }

  async function cleanup() {
    await admin('cleanup')
    await page.locator('main form button[type="submit"]').first().click()
    await until('cleanup settings saved', async () => (await notice()).includes(t('adminCleanupSaved')))
    await button(t('adminRunCleanup')).click()
    await until('manual cleanup answered', async () => (await page.locator('main').innerText()).includes(t('adminCleanupDone')))
  }

  async function sso() {
    const found = async () => list(await get('/api/v2/admin/oidc-providers/')).find((p) => p.slug === tag)
    await admin('sso')
    await button(t('adminSsoAddProvider')).click()
    await dialog.getByLabel(t('adminSsoProviderName')).fill(tag)
    await dialog.getByLabel(t('adminSsoSlug')).fill(tag)
    await dialog.getByLabel(t('adminSsoIssuer')).fill('https://sso.invalid')
    await dialog.getByLabel(t('adminSsoClientId')).fill('link2nas')
    await dialog.getByLabel(t('adminSsoClientSecret')).fill('secret-de-demonstration')
    await dialog.locator('button[type="submit"]').click()
    await until('sso provider added', async () => Boolean(await found()))

    const row = page.locator('main li').filter({ hasText: tag })
    await button(t('adminSsoTestDiscovery'), row).click()
    await until('discovery failure said', async () => (await row.innerText()).length > 0 && await row.getByRole('alert').or(row.getByRole('status')).count() > 0)
    await button(`${t('adminEditShort')} : ${tag}`).click()
    await dialog.getByLabel(t('adminSsoProviderName')).fill(`${tag} modifié`)
    await dialog.locator('button[type="submit"]').click()
    await until('sso provider edited', async () => (await found()).name === `${tag} modifié`)
    await button(`${t('delete')} : ${tag} modifié`).click()
    await button(t('delete'), dialog).click()
    await until('sso provider deleted', async () => !await found())
  }

  async function notifications() {
    const rule = async () => list(await get('/api/v2/notifications/rules'))[0]
    await session.goto('/notifications')
    const first = await rule()
    const box = page.getByRole('checkbox', { name: new RegExp(first.name) })
    for (const next of [!first.is_enabled, first.is_enabled]) {
      await box.click()
      await until(`rule ${next ? 'enabled' : 'disabled'}`, async () => (await rule()).is_enabled === next)
    }
    // The demo channel leads nowhere: the refusal must be said in French.
    await button(t('notifTestSendBtn')).click()
    await until('test refusal in French', async () => {
      const text = await notice()
      return /[éè]/.test(text) && !/Please|Failed/.test(text.split('\n')[0])
    })
  }

  return [['forms', forms], ['services', services], ['cleanup', cleanup], ['sso', sso], ['notifications', notifications]]
}
