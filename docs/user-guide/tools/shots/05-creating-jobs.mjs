// Chapter 5, "Creating jobs".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '05-creating-jobs'
const magnet = (digit, name) => `magnet:?xt=urn:btih:${digit.repeat(40)}&dn=${name}`
const FIRST = magnet('1', 'debian-13.2.0-amd64-DVD-1.iso')
const SECOND = magnet('2', 'linuxmint-22.2-cinnamon-64bit.iso')
const torrent = (name) => ({ name, mimeType: 'application/x-bittorrent', buffer: Buffer.from('d8:announce0:e') })

export default async function creatingJobs({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)
  const form = page.locator('form', { has: page.locator('#drop') })
  const send = form.getByRole('button', { name: t('send'), exact: true })

  // A first job, so that sending its link again shows what a duplicate gives.
  await page.locator('#drop').fill(FIRST)
  await send.click()
  await page.getByText(t('itemCreated')).waitFor()
  await visit(page, `${baseUrl}/dashboard`)

  // 1. Two links, with the choice of provider and destination open.
  await page.locator('#drop').fill(`${FIRST}\n${SECOND}`)
  await form.getByRole('button', { name: t('change'), exact: true }).click()
  await page.locator('#drop').evaluate((el) => { el.scrollTop = 0 })
  await shoot(`${DIR}/01-drop`, form)

  // 2. The outcome, line by line.
  await send.click()
  await page.getByText(t('itemReused')).waitFor()
  await page.getByText(t('itemCreated')).waitFor()
  await shoot(`${DIR}/02-outcome`, page.locator('div[aria-live="polite"]', { hasText: t('itemReused') }))

  // 3. Torrent files, chosen but not sent.
  await visit(page, `${baseUrl}/jobs/new`)
  await page.getByRole('tab', { name: t('tabTorrent') }).click()
  await page.locator('input[type="file"]').setInputFiles([
    torrent('debian-13.2.0-amd64-netinst.iso.torrent'), torrent('ubuntu-26.04-desktop-amd64.iso.torrent'),
  ])
  await shoot(`${DIR}/03-torrent`, card(page, t('submit')))

  // 4. The association of magnet links.
  await visit(page, `${baseUrl}/settings?section=magnet`)
  await shoot(`${DIR}/04-magnet-links`, card(page, t('magnetSectionTitle')))
}
