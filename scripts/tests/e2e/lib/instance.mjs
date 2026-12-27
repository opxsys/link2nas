// The throwaway instance started by run.sh: reaching it, seeding it, reading its mail.
import { execFile } from 'node:child_process'
import net from 'node:net'
import { randomBytes } from 'node:crypto'
import { promisify } from 'node:util'

const run = promisify(execFile)
const { BASE_URL, UPSTREAM, E2E_ID } = process.env

if (!E2E_ID?.startsWith('l2n-e2e-') || !UPSTREAM || !/^http:\/\/127\.0\.0\.1:(?!5000$)\d+$/.test(BASE_URL ?? '')) {
  console.error('[KO] Start these scenarios with scripts/tests/e2e/run.sh')
  process.exit(2)
}

export const BASE = BASE_URL
export const admin = { email: 'admin@test.local', password: randomBytes(12).toString('hex') }

// The container is on an internal network. Serving it on 127.0.0.1 gives the browser a
// secure context, which the magnet handler needs.
export function startForwarder() {
  const [host, port] = UPSTREAM.split(':')
  const server = net.createServer((client) => {
    const upstream = net.connect(Number(port), host)
    client.on('error', () => upstream.destroy())
    upstream.on('error', () => client.destroy())
    client.pipe(upstream).pipe(client)
  })
  return new Promise((ready) => server.listen(Number(new URL(BASE).port), '127.0.0.1', () => {
    server.unref()
    ready(server)
  }))
}

export async function api(path, body, token, method = body ? 'POST' : 'GET') {
  const response = await fetch(BASE + path, {
    method,
    body: body && JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', ...(token && { 'X-Api-Key': token }) },
  })
  return { status: response.status, body: await response.json().catch(() => ({})) }
}

async function expectOk(path, body, token, method) {
  const answer = await api(path, body, token, method)
  if (answer.status >= 300 || answer.body.error) throw new Error(`setup: ${path} answered ${answer.status}`)
  return answer.body
}

async function waitUntilUp() {
  for (let i = 0; i < 60; i++) {
    const answer = await api('/api/v2/setup/status').catch(() => null)
    if (answer?.status === 200) return answer.body
    await new Promise((r) => setTimeout(r, 1000))
  }
  throw new Error('the instance did not start')
}

/** Only ever an empty instance: these scenarios create accounts and change settings. */
export async function emptyInstance() {
  const status = await waitUntilUp()
  if (status.setup_required !== true) throw new Error('refusing an instance that is already set up')
}

/** Mail settings, a dummy provider and a local destination; the administrator if the form failed. */
export async function seed() {
  const status = await waitUntilUp()
  if (status.setup_required) {
    await expectOk('/api/v2/setup/first-admin', { ...admin, display_name: 'Admin', preferred_language: 'en' })
  }
  // No API does this for the first admin: verified address (magic link) and local space.
  await run('docker', ['exec', `${E2E_ID}-web`, 'python', '-c',
    "import sqlite3; c = sqlite3.connect('/app/data/e2e.sqlite3'); " +
    "c.execute('update users set email_verified_at = created_at, can_use_local_space = 1'); c.commit()"])
  const { token } = await expectOk('/api/v2/auth/login', admin)

  await expectOk('/api/v2/admin/smtp-settings', {
    enabled: true, host: `${E2E_ID}-smtp`, port: 2525, username: 'sink', password: 'sink',
    from_email: 'noreply@test.local', from_name: 'Link2NAS e2e', use_tls: false, use_ssl: false,
  }, token, 'PUT')
  await expectOk('/api/v2/providers',
    { provider_type: 'realdebrid', name: 'dummy', api_key: 'dummy', is_default: true }, token)
  await expectOk('/api/v2/destinations',
    { destination_type: 'local', name: 'local', config_json: '{}', is_default: true }, token)
  return token
}

/** Waits for a mailed link to this page, and returns the path of the latest one. */
export async function mailPath(page) {
  const link = new RegExp(`/${page}\\?token=[A-Za-z0-9._~%-]+`, 'g')
  for (let i = 0; i < 40; i++) {
    const { stdout } = await run('docker', ['logs', `${E2E_ID}-smtp`])
    const found = stdout.match(link)
    if (found) return found.at(-1)
    await new Promise((r) => setTimeout(r, 500))
  }
  throw new Error(`no mail received for /${page}`)
}
