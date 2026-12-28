// Chapter 3, "Interface, themes and accessibility".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '03-interface-themes-accessibility'

export default async function appearance({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 520 })
  await signIn(page, baseUrl, lang)

  // 1. The side menu, open.
  const rail = page.locator('header').filter({ has: page.getByRole('navigation', { name: t('navMain') }) })
  await shoot(`${DIR}/01-menu`, rail, { pad: 0 })

  // 2. The account window.
  await page.setViewportSize({ width: 1280, height: 900 })
  await rail.getByRole('button').last().click()
  await shoot(`${DIR}/03-account`, page.getByRole('dialog'), { pad: 0 })
  await page.keyboard.press('Escape')

  // 3. The themes of the accessibility settings.
  await visit(page, `${baseUrl}/settings?section=accessibility`)
  await shoot(`${DIR}/04-themes`, card(page, t('sectionTheme')))

  // 4. The same application on a phone.
  await page.setViewportSize({ width: 390, height: 844 })
  await visit(page, `${baseUrl}/dashboard`)
  await shoot(`${DIR}/02-phone`, page.locator('body'), { pad: 0 })
}
