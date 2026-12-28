// Chapter 8, "Prowlarr search". The Prowlarr behind it is the fictional one of fake_prowlarr.py.
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '08-prowlarr-search'

export default async function prowlarrSearch({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)

  await visit(page, `${baseUrl}/settings?section=prowlarr`)
  // The address of the fictional Prowlarr changes at each run: show a stable one, without saving it.
  await page.locator('main input[type="url"]').evaluate((el) => { el.value = 'http://prowlarr.example.test:9696' })
  await shoot(`${DIR}/01-settings`, card(page, t('prowlarrApiTitle')))

  await visit(page, `${baseUrl}/prowlarr`)
  await page.getByLabel(t('prowlarrSearchQuery'), { exact: true }).fill('debian')
  await page.getByRole('button', { name: t('prowlarrSearchBtn'), exact: true }).click()
  await page.getByRole('button', { name: t('prowlarrResultAddStart') }).first().waitFor()
  await page.waitForLoadState('networkidle')
  await shoot(`${DIR}/02-results`, page.locator('main > *').first(), { pad: 0 })
}
