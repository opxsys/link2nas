// Chapter 6, "Links only" mode.
// instance: seeded
import { signIn, visit } from '../shot.mjs'

const DIR = '06-links-only-mode'
const JOB = 'Blender.Open.Movies.Collection'

export default async function linksOnly({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1440, height: 900 })
  await signIn(page, baseUrl, lang)
  await visit(page, `${baseUrl}/jobs`)
  await page.getByText(JOB).first().click()

  const panel = page.locator(`aside[aria-label="${t('jobDetails')}"]`)
  await panel.getByRole('tab', { name: t('tabSummary') }).waitFor()
  await shoot(`${DIR}/01-ready-summary`, panel, { pad: 0 })

  await panel.getByRole('tab', { name: t('tabLinks') }).click()
  await page.waitForLoadState('networkidle')
  await shoot(`${DIR}/02-links-tab`, panel, { pad: 0 })
}
