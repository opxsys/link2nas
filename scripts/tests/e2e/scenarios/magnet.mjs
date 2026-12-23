// Magnet links: activation, submission, resume after sign-in, other tabs, return.
// They run after the sign-in scenarios, with a session open.
import { BASE, api } from '../lib/instance.mjs'

export function magnetScenarios({ context, page, at, goto, stored, signIn, signOut }, token) {
  let key
  const hash = (i) => String(i).repeat(40)
  const open = (i, name) => goto(
    `/magnet#k=${key}&u=${encodeURIComponent(`magnet:?xt=urn:btih:${hash(i)}&dn=${name}`)}`)
  async function created(i) {
    const { body } = await api('/api/v2/jobs', null, token)
    if (!JSON.stringify(body).includes(hash(i))) throw new Error('job not created')
  }

  return [
    ['magnet: activate in settings', async () => {
      await goto('/settings?section=magnet')
      await page.getByRole('button', { name: 'Associate magnet links' }).click()
      await page.waitForFunction(() => localStorage.getItem('link2nas_magnet_key'))
      key = await stored('link2nas_magnet_key')
    }],
    ['magnet: signed in, submitted automatically to /jobs', async () => {
      await goto('/dashboard')
      await open(1, 'auto-one')
      await at('/jobs')
      await created(1)
      await page.getByText('auto-one').first().waitFor()
    }],
    ['magnet: received signed out, resumed after sign-in', async () => {
      await signOut()
      await open(2, 'after-login')
      await at('/login')
      await signIn()
      const confirm = page.getByRole('button', { name: 'Add and start' })
      await Promise.race([page.waitForURL((u) => u.pathname === '/jobs'), confirm.waitFor()])
      if (new URL(page.url()).pathname !== '/jobs') await confirm.click()
      await at('/jobs')
      await created(2)
    }],
    ['cross-tab: the other tab shows the new job without reload', async () => {
      const other = await context.newPage()
      // No 5 s polling in this tab: only the BroadcastChannel message can bring the job in.
      await other.addInitScript(() => {
        const set = window.setInterval.bind(window)
        window.setInterval = (fn, ms, ...rest) => (ms === 5000 ? 0 : set(fn, ms, ...rest))
      })
      await other.goto(BASE + '/jobs')
      await other.getByText('after-login').first().waitFor()
      await other.waitForTimeout(1000)
      await open(3, 'cross-tab')
      await at('/jobs')
      await created(3)
      await other.getByText('cross-tab').first().waitFor({ timeout: 3000 })
      await other.close()
    }],
    ['magnet: "return to the previous page" goes back', async () => {
      await goto('/settings?section=magnet')
      await page.locator('input[type=radio]').nth(1).check()
      // The provider cannot be reached: the job fails to start, so the app must stay.
      await goto('/notifications')
      await at('/notifications')
      await open(4, 'go-back-failed')
      await at('/jobs')
      await created(4)
      // Same flow with the provider success SIMULATED in the answer.
      await page.route('**/api/v2/jobs/bulk', async (route) => {
        const response = await route.fetch()
        const json = await response.json()
        for (const item of json.jobs) {
          item.error = null
          item.job.status = 'started'
        }
        await route.fulfill({ response, json })
      })
      await goto('/notifications')
      await at('/notifications')
      await open(5, 'go-back')
      await at('/notifications')
      await created(5)
      await page.unroute('**/api/v2/jobs/bulk')
    }],
  ]
}
