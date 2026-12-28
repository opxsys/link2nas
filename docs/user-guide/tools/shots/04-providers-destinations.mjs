// Chapter 4, "Providers and destinations".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '04-providers-destinations'

export default async function providers({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)
  const dialog = page.getByRole('dialog')

  // 1. The provider profiles, then the edit window of the first one.
  await visit(page, `${baseUrl}/settings?section=providers`)
  await shoot(`${DIR}/01-providers`, card(page, t('sectionProviders')))
  await page.getByRole('button', { name: new RegExp(`^${t('titleEdit')}`) }).first().click()
  await shoot(`${DIR}/02-edit-provider`, dialog, { pad: 0 })
  await page.keyboard.press('Escape')

  // 2. The destinations, then the form of a new Synology NAS (not saved).
  await visit(page, `${baseUrl}/settings?section=destinations`)
  await shoot(`${DIR}/03-destinations`, card(page, t('sectionDestinations')))
  await page.getByRole('button', { name: t('addDestination') }).first().click()
  await dialog.getByLabel(t('colName'), { exact: true }).fill(lang === 'fr' ? 'NAS du bureau' : 'Office NAS')
  await dialog.getByLabel(t('labelSynologyUrl'), { exact: true }).fill('https://nas.example.test:5001')
  await dialog.getByLabel(t('labelUsername'), { exact: true }).fill('link2nas')
  await shoot(`${DIR}/04-add-synology`, dialog, { pad: 0 })
}
