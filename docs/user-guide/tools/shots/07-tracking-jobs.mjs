// Chapter 7, "Tracking jobs": the list, the details, the errors.
// instance: seeded
import { signIn, visit } from '../shot.mjs'

const DIR = '07-tracking-jobs'
const RUNNING = 'ubuntu-26.04-desktop-amd64.iso'
const FAILED = 'Tears.of.Steel.2012.1080p'
const SEND_FAILED = 'Elephants.Dream.2006.1080p'

export default async function trackingJobs({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1440, height: 900 })
  await signIn(page, baseUrl, lang)
  await visit(page, `${baseUrl}/jobs`)
  const panel = page.locator(`aside[aria-label="${t('jobDetails')}"]`)
  const open = async (name) => {
    await page.locator('main').getByText(name).first().click()
    await panel.getByText(name).first().waitFor()
    await page.waitForLoadState('networkidle')
  }

  // 1. The whole page, with a downloading job open.
  await open(RUNNING)
  await shoot(`${DIR}/01-list`, page.locator('body'), { pad: 0 })

  // 2 to 4. The details: running, failed, and ready with a failed sending.
  await shoot(`${DIR}/02-detail`, panel, { pad: 0 })
  await open(FAILED)
  await shoot(`${DIR}/03-error`, panel, { pad: 0 })
  await open(SEND_FAILED)
  await panel.getByRole('tab', { name: t('tabDestination') }).click()
  await shoot(`${DIR}/04-send-failed`, panel, { pad: 0 })
}
