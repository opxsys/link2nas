// Parity, the account side of the settings: profile, home page, password,
// theme and magnet links. Run by settings-actions.mjs.
import { signIn, t } from './session.mjs'

export function accountSteps({ env, tag, get, until, session, button, open }) {
  const { page } = session

  async function account() {
    await open('account')
    await page.locator('#acc-display-name').fill(tag)
    // The e-mail choice only shows with a mail server: the demo has none.
    const emails = page.getByRole('checkbox', { name: t('labelReceiveEmails') })
    if (await emails.count()) await emails.click()
    await button(t('saveProfile')).click()
    await until('profile saved', async () => (await get('/api/v2/me')).display_name === tag)
  
    const home = page.locator('select:has(option[value="jobs"])')
    const homeCard = home.locator('xpath=ancestor::*[.//button][1]')
    for (const value of ['jobs', 'dashboard']) {
      // The card reads the settings again after a save: change nothing before that.
      const reread = page.waitForResponse((r) => r.url().endsWith('/me/integration-settings') && r.request().method() === 'GET')
      await home.selectOption(value)
      await button(t('save'), homeCard).click()
      await reread
      await page.waitForTimeout(250)
      await until(`home page set to ${value}`, async () => (await get('/api/v2/me/integration-settings')).home_page === value)
    }
  
    // Changed, proven by a sign-in, then put back: the other checks use it.
    let current = env.ADMIN_PASSWORD
    for (const next of [`${env.ADMIN_PASSWORD}-X1`, env.ADMIN_PASSWORD]) {
      await open('account')
      await page.locator('#acc-current-pw').fill(current)
      await page.locator('#acc-new-pw').fill(next)
      await page.locator('#acc-confirm-pw').fill(next)
      await button(t('changePasswordBtn')).click()
      await until('password changed', async () => await page.getByText(t('passwordChanged'), { exact: true }).count() > 0)
      await signIn({ ...env, ADMIN_PASSWORD: next })
      current = next
    }
  }
  
  async function theme() {
    await open('accessibility')
    for (const [key, stored] of [['themeDark', 'night'], ['themeHighContrast', 'high_contrast'], ['themeColorblind', 'colorblind'], ['themeAuto', 'auto'], ['themeLight', 'light']]) {
      await page.locator('main button').filter({ has: page.getByText(t(key), { exact: true }) }).click()
      await until(`theme ${stored} kept by the server`, async () => (await get('/api/v2/me')).ui_theme === stored)
    }
  }
  
  async function magnet() {
    await open('magnet')
    if (!await page.evaluate(() => 'registerProtocolHandler' in navigator)) {
      return until('magnet links said unsupported', async () =>
        await page.getByText(t('magnetUnsupported'), { exact: true }).count() === 1)
    }
    const choice = page.locator('main input[type="radio"]').nth(1)
    await choice.check()
    await page.reload()
    await choice.waitFor()
    await until('magnet choice kept', () => choice.isChecked())
    await button(t('magnetActivate')).click()
    await until('magnet handler asked for without error', async () => !session.errors.length
      && await button(t('magnetDeactivate')).isEnabled())
    await button(t('magnetDeactivate')).click()
  }

  return [account, theme, magnet]
}
