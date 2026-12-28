// Chapter 9, "Notifications".
// instance: seeded
import { signIn, visit } from '../shot.mjs'

const DIR = '09-notifications'

export default async function notifications({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)
  const dialog = page.getByRole('dialog')

  // 1. Channels and rules.
  await visit(page, `${baseUrl}/settings?section=notifications`)
  await shoot(`${DIR}/01-settings`, page.locator('main h2').first().locator('xpath=ancestor::div[contains(@class,"flex-col")][1]'))

  // 2. A new Gotify channel (not saved).
  await page.getByRole('button', { name: t('addChannel') }).first().click()
  await dialog.locator('select').first().selectOption('gotify')
  await dialog.getByLabel(t('colName')).first().fill(lang === 'fr' ? 'Téléphone' : 'Phone')
  await dialog.locator('input[type="url"]').fill('https://gotify.example.test')
  await dialog.locator('input[type="password"]').fill('jeton-fictif')
  await shoot(`${DIR}/02-add-channel`, dialog, { pad: 0 })

  // 3. The page of the user's notifications.
  await page.setViewportSize({ width: 1280, height: 1120 })
  await visit(page, `${baseUrl}/notifications`)
  await shoot(`${DIR}/03-my-notifications`, page.locator('body'), { pad: 0 })
}
