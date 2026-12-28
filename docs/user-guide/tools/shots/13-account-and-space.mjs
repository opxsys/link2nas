// Chapter 13, "Account and personal space".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '13-account-and-space'
const EXAMPLE = 'https://link2nas.example.test/u/exemple-adresse-personnelle/'

export default async function accountAndSpace({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)

  await visit(page, `${baseUrl}/settings?section=account`)
  await shoot(`${DIR}/01-profile`, card(page, t('sectionProfile')))

  // The real address is random and local: the picture shows an example one.
  await visit(page, `${baseUrl}/settings?section=space`)
  const address = page.locator('main code')
  const real = (await address.innerText()).trim()
  await address.evaluate((el, value) => { el.textContent = value }, EXAMPLE)
  await shoot(`${DIR}/02-my-space`, card(page, t('sectionMySpace')))

  // The page that this address opens, without being signed in.
  await visit(page, `${baseUrl}${new URL(real, baseUrl).pathname}`)
  for (const folder of ['downloads', lang === 'fr' ? 'Films' : 'Movies']) {
    await page.locator('a', { hasText: folder }).last().click()
    await page.waitForLoadState('networkidle')
  }
  await shoot(`${DIR}/03-public-page`, page.locator('body'), { pad: 0 })
}
