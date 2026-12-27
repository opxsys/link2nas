// A new installation: the first administrator, through the sign-in page.
import { admin } from '../lib/instance.mjs'

export function setupScenarios({ page, at, goto }) {
  const create = () => page.getByRole('button', { name: 'Create administrator' }).click()
  const fill = async (password, confirm = password) => {
    await page.fill('#setup-pw', password)
    await page.fill('#setup-confirm-pw', confirm)
    await create()
  }
  return [
    ['first administrator: errors stay on the form, then the account is created', async () => {
      await goto('/login')
      await page.fill('#setup-name', 'Admin')
      await page.fill('#setup-email', admin.email)
      await fill(admin.password, `${admin.password}x`)
      await page.getByText('Passwords do not match.').waitFor()
      await fill('short')
      await page.getByText(/at least 10 characters/).waitFor()
      await fill(admin.password)
      await at('/dashboard')
      // The next scenarios start signed out.
      await page.evaluate(() => localStorage.clear())
    }],
  ]
}
