// Chapter 12, "Signing in": the page of an instance with e-mail and one OIDC provider set up.
// instance: seeded
import { visit } from '../shot.mjs'

export default async function signingIn({ page, shoot, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await visit(page, `${baseUrl}/login`)
  await page.getByRole('button', { name: t('signIn'), exact: true }).waitFor()
  await shoot('12-signing-in/01-login', page.locator('main form').first().locator('..'))
}
