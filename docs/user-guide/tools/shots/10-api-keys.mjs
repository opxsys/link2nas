// Chapter 10, "API keys".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '10-api-keys'

export default async function apiKeys({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)
  await visit(page, `${baseUrl}/settings?section=api-keys`)
  await shoot(`${DIR}/01-keys`, card(page, t('sectionApiKeys')))

  // A new key: its secret is shown once. The picture gets an example value instead of the real one.
  await page.getByRole('button', { name: t('createKey') }).first().click()
  const dialog = page.getByRole('dialog')
  await dialog.locator('input[type="text"]').first().fill(lang === 'fr' ? 'Prowlarr du salon' : 'Living-room Prowlarr')
  await dialog.getByRole('checkbox').first().check()
  await dialog.locator('form button[type="submit"]').click()
  const secret = page.locator('main code.break-all')
  const notice = secret.locator('xpath=../..')
  await secret.waitFor()
  await secret.evaluate((el) => { el.textContent = 'l2n_exemple_0000000000000000000000000000000000000000' })
  await shoot(`${DIR}/02-new-key`, notice)
}
