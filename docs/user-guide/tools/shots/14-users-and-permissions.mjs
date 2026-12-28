// Chapter 14, "Users and permissions".
// instance: seeded
import { card, signIn, visit } from '../shot.mjs'

const DIR = '14-users-and-permissions'

export default async function users({ page, shoot, lang, t, baseUrl }) {
  await page.setViewportSize({ width: 1280, height: 900 })
  await signIn(page, baseUrl, lang)
  await visit(page, `${baseUrl}/admin?section=users`)
  const content = page.locator('main > *').first()
  await shoot(`${DIR}/01-users`, content, { pad: 0 })

  // The actions of one account that is not the administrator's own.
  const name = lang === 'fr' ? 'Noa Petit' : 'Noa Small'
  await page.getByRole('button', { name: `${t('colActions')} : ${name}` }).click()
  await shoot(`${DIR}/03-actions`, page.getByRole('dialog'), { pad: 0 })
  await page.keyboard.press('Escape')

  await page.getByRole('button', { name: t('adminCreateUser') }).first().click()
  await shoot(`${DIR}/02-create-user`, card(page, t('adminCreateUserTitle')))
}
