// Chapter 18, "Single-user and multi-user modes".
// instance: seeded single-user
import { visit } from '../shot.mjs'

export default async function singleUser({ page, shoot, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  // No sign-in in this mode: the address is enough.
  await visit(page, `${baseUrl}/admin`)
  await shoot('18-single-multi-user/01-admin', page.locator('main > *').first(), { pad: 0 })
}
