// Chapter 17, "Announcements, system status and diagnostics".
// instance: seeded
import { signIn, visit } from '../shot.mjs'

const DIR = '17-announcements-status-diagnostics'

export default async function announcements({ page, shoot, lang, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 1100 })
  await signIn(page, baseUrl, lang)

  await visit(page, `${baseUrl}/announcements`)
  const content = page.locator('main > *').first()
  const banner = page.getByRole('region').filter({ has: page.locator('button') }).first()
  await shoot(`${DIR}/01-banner`, [banner, content], { pad: 0 })

  await visit(page, `${baseUrl}/admin?section=announcements&action=create`)
  await shoot(`${DIR}/02-new-announcement`, page.locator('main form').first().locator('..'), { pad: 0 })

  await visit(page, `${baseUrl}/maintenance`)
  await shoot(`${DIR}/03-system-state`, content, { pad: 0 })
}
