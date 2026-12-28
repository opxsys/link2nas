// Chapter 2, "First run": from an empty installation to a first job and a destination.
const DIR = '02-first-run'
const PASSWORD = 'fictional-demo-password'
const MAGNET = 'magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=demo-linux-12.5-amd64.iso'
const WORDS = {
  fr: { name: 'Camille Exemple', email: 'admin@exemple.test', provider: 'Mon Real-Debrid', destination: 'Stockage du serveur', folder: 'telechargements' },
  en: { name: 'Alex Example', email: 'admin@example.test', provider: 'My Real-Debrid', destination: 'Server storage', folder: 'downloads' },
}

export default async function firstRun({ page, shoot, lang, t, baseUrl }) {
  const words = WORDS[lang]
  const dialog = page.getByRole('dialog')

  // 1. The first administrator account.
  await page.goto(`${baseUrl}/login`)
  await page.getByLabel(t('displayName'), { exact: true }).fill(words.name)
  await page.getByLabel(t('email'), { exact: true }).fill(words.email)
  await page.getByLabel(t('password'), { exact: true }).fill(PASSWORD)
  await page.getByLabel(t('confirmPassword'), { exact: true }).fill(PASSWORD)
  await shoot(`${DIR}/01-admin-account`, page.locator('main form').locator('..'))
  await page.getByRole('button', { name: t('createAdmin') }).click()

  // 2. The home page says what is left to do.
  const steps = page.locator('section[aria-labelledby="first-steps"]')
  await shoot(`${DIR}/02-before-first-job`, steps)

  // 3. A provider.
  await steps.getByRole('link', { name: `${t('configure')} : ${t('stepProvider')}` }).click()
  await page.getByRole('button', { name: t('addProvider') }).first().click()
  await dialog.getByLabel(t('colName'), { exact: true }).fill(words.provider)
  await dialog.getByLabel(t('labelProviderType'), { exact: true }).selectOption('realdebrid')
  await dialog.getByLabel(t('labelApiKey'), { exact: true }).fill('fictional-demo-key')
  await dialog.getByLabel(t('badgeDefault')).check()
  await shoot(`${DIR}/03-add-provider`, dialog, { pad: 0 })
  await dialog.getByRole('button', { name: t('addProvider') }).click()
  await dialog.waitFor({ state: 'hidden' })

  // 4. A first link, without a destination.
  await page.goto(`${baseUrl}/dashboard`)
  const drop = page.locator('form:has(#drop)')
  await drop.locator('#drop').fill(MAGNET)
  await shoot(`${DIR}/04-first-link`, drop)
  await drop.getByRole('button', { name: t('send'), exact: true }).click()
  const outcome = page.getByRole('region', { name: t('submissionResult') })
  await shoot(`${DIR}/05-submission-result`, outcome)

  // 5. Following the job until its links are ready.
  await page.goto(`${baseUrl}/jobs`)
  await page.getByText('demo-linux-12.5-amd64.iso').first().click()
  const panel = page.getByRole('complementary', { name: t('jobDetails') })
  // The scheduler checks the provider every few seconds: wait for the final status.
  await panel.getByRole('button', { name: t('copyLink') }).first().waitFor({ timeout: 45_000 })
  await panel.getByRole('tab', { name: t('tabLinks') }).click()
  await shoot(`${DIR}/06-job-links`, panel, { pad: 0 })

  // 6. A destination: the local space must first be granted to the account.
  await page.goto(`${baseUrl}/settings?section=destinations`)
  await page.getByRole('button', { name: t('addDestination') }).first().click()
  const type = dialog.getByLabel(t('labelDestinationType'), { exact: true })
  await shoot(`${DIR}/07-local-space-missing`,
    [dialog.getByText(t('labelDestinationType'), { exact: true }), type, dialog.getByText(t('destLocalNotGranted'))])
  await dialog.getByRole('button', { name: t('cancel') }).click()

  await page.goto(`${baseUrl}/admin?section=users`)
  await page.getByRole('button', { name: t('adminEditShort') }).first().click()
  const rights = page.locator('div:has(> label > #eu-space)')
  await page.locator('#eu-space').check()
  const save = page.locator('form:has(#eu-space)').getByRole('button', { name: t('saveChanges') })
  await shoot(`${DIR}/08-grant-local-space`, [rights, save])
  await save.click()
  await page.waitForTimeout(800)

  await page.goto(`${baseUrl}/settings?section=destinations`)
  await page.getByRole('button', { name: t('addDestination') }).first().click()
  await dialog.getByLabel(t('colName'), { exact: true }).fill(words.destination)
  await dialog.getByLabel(t('labelDestinationType'), { exact: true }).selectOption('local')
  await dialog.getByLabel(t('labelBasePath'), { exact: true }).fill(words.folder)
  await dialog.getByLabel(t('badgeDefault')).check()
  await shoot(`${DIR}/09-local-destination`, dialog, { pad: 0 })

  // The chapter says new jobs go to the default destination: check it on the home page.
  await dialog.getByRole('button', { name: t('addDestination') }).click()
  await dialog.waitFor({ state: 'hidden' })
  await page.goto(`${baseUrl}/dashboard`)
  await page.locator('form:has(#drop)').getByText(words.destination).waitFor()
}
