// Chapter 1, "Overview": the home page of an instance in use.
// instance: seeded
import { signIn } from '../shot.mjs'

export default async function overview({ page, shoot, lang, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 1100 })
  await signIn(page, baseUrl, lang)
  // The picture stops just under the recent jobs: rows are not as high in both languages.
  const list = await page.getByRole('table').boundingBox()
  await page.setViewportSize({ width: 1280, height: Math.ceil(list.y + list.height) + 8 })
  await shoot('01-overview/01-home', page.locator('body'), { pad: 0 })
}
