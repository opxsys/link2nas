// Chapter 15, "Instance settings".
// instance: seeded
import { signIn, visit } from '../shot.mjs'

const DIR = '15-instance-settings'

export default async function instanceSettings({ page, shoot, lang, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)

  await visit(page, `${baseUrl}/admin`)
  await shoot(`${DIR}/01-overview`, page.locator('main > *').first(), { pad: 0 })

  // The settings forms: the section panel only, without the menu already shown above.
  const panel = page.locator('main nav').locator('xpath=following-sibling::*[1]')
  for (const [section, name] of [['security', '02-security'], ['runtime', '03-runtime'], ['cleanup', '04-cleanup']]) {
    await visit(page, `${baseUrl}/admin?section=${section}`)
    await shoot(`${DIR}/${name}`, panel, { pad: 0 })
  }
}
