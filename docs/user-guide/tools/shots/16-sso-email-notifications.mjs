// Chapter 16, "SSO, identity proxy, e-mails and notifications".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '16-sso-email-notifications'

export default async function ssoAndEmail({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 1600 })
  await signIn(page, baseUrl, lang)

  // Fictional values, typed to show what goes where; nothing is saved.
  await visit(page, `${baseUrl}/admin?section=sso`)
  await page.getByRole('button', { name: t('adminSsoAddProvider') }).first().click()
  const form = page.getByRole('dialog')
  const values = ['Keycloak', 'keycloak', 'https://sso.example.test/realms/link2nas', 'link2nas']
  // The fields carry generated ids ending in their rank: name, slug, issuer, client id.
  for (const [rank, value] of values.entries()) await form.locator(`input[id$="-${rank + 1}"]`).fill(value)
  await form.locator('input[id$="-1"]').focus()
  await shoot(`${DIR}/01-oidc`, form)

  await page.setViewportSize({ width: 1280, height: 1100 })
  await visit(page, `${baseUrl}/admin?section=emails`)
  await shoot(`${DIR}/02-smtp`, card(page, t('adminSmtpConfigTitle')))
  await page.getByRole('button', { name: t('adminEmailTabTemplates'), exact: true }).click()
  await page.waitForLoadState('networkidle')
  // The template in the language of the manual.
  await card(page, t('adminTplTitle')).locator('select').nth(1).selectOption(lang)
  await page.waitForLoadState('networkidle')
  await shoot(`${DIR}/03-template`, card(page, t('adminTplTitle')))
}
