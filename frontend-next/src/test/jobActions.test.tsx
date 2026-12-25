// Which actions a job offers, and what each one sends. These expectations were
// recorded on the beta.10 panel: the redesigned inspector must match them.
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import JobDetailsSheet from '@/pages/Jobs/JobDetailsSheet'
import type { RealJob } from '@/api/jobs'

const provider = (id: string) => ({ id, name: id, provider_type: 'realdebrid', is_default: false })
const destination = (id: string) => ({ id, name: id, destination_type: 'synology', is_default: false })

function job(over: Partial<RealJob>): RealJob {
  return {
    id: 'job-1', source_type: 'magnet', source_value: 'magnet:?dn=Release', status: 'completed',
    allowed_actions: [], provider_config_id: 'p1', provider_name: 'realdebrid', provider_type: 'realdebrid',
    provider_profile_name: 'p1', provider_resource_id: null, provider_status: null, provider_available: true,
    destination_config_id: null, destination_name: null, destination_type: null,
    destination_profile_name: null, destination_available: false, output_mode: 'single', output_links: [],
    filename: 'Release', filesize: 100, progress: 100, download_url: null, debrid_link: null, files: [],
    send_to_destination: false, sent_to_destination: false, destination_status: null,
    destination_message: null, destination_message_key: null, destination_message_params: null,
    destination_progress: 0, destination_path: null, destination_display_path: null,
    destination_last_attempt: null, sent_to_destination_at: null, error_message: null,
    created_at: '2026-01-01T10:00:00+00:00', updated_at: '2026-01-01T10:00:00+00:00', started_at: null,
    completed_at: null, cancelled_at: null, torrent_id: null, torrent_status: null,
    active_provider_configs: [provider('p1')], active_real_destination_configs: [],
    can_clone_with_other_provider: false, can_send_to_other_destination: false, ...over,
  }
}

const atNas = { destination_config_id: 'd1', destination_name: 'synology', destination_type: 'synology' }
const two = [destination('d1'), destination('d2')]

/** [case, job, buttons offered besides Close and the links shortcut] */
const CASES: [string, Partial<RealJob>, string[]][] = [
  ['created', { status: 'created', allowed_actions: ['start', 'cancel'] }, ['Start', 'Cancel', 'Delete']],
  ['downloading', { status: 'downloading', allowed_actions: ['cancel', 'refresh'] },
    ['Refresh', 'Cancel', 'Delete']],
  ['waiting for files', { status: 'waiting_files_selection', allowed_actions: ['select_files', 'cancel'] },
    ['Select all files', 'Cancel', 'Delete']],
  ['failed, other providers', { status: 'failed', allowed_actions: ['restart'], can_clone_with_other_provider: true,
    active_provider_configs: [provider('p1'), provider('p2')] }, ['Restart', 'Clone', 'Delete']],
  ['cancelled', { status: 'cancelled', allowed_actions: ['restart'] }, ['Restart', 'Delete']],
  ['ready, one destination, one link', { download_url: 'https://x/1', debrid_link: 'https://y/1',
    active_real_destination_configs: [destination('d1')] }, ['Copy link', 'Regenerate', 'Send', 'Delete']],
  ['ready, two destinations', { active_real_destination_configs: two }, ['Send', 'Delete']],
  ['sent', { ...atNas, sent_to_destination: true, allowed_actions: ['resend'],
    active_real_destination_configs: two }, ['Resend', 'Other dest', 'Delete']],
  ['one link per file', { output_mode: 'per_file', status: 'ready',
    output_links: [{ url: 'https://x/a' }, { url: 'https://x/b' }],
    files: [{ id: 1, path: 'a', filename: 'a', bytes: 1, filesize: 1, debrid_link: null, download_url: 'https://x/a' }] },
    ['Copy all', 'Delete']],
  ['local download running', { destination_name: 'local', destination_type: 'local', destination_config_id: 'd1',
    destination_status: 'downloading', status: 'downloaded', allowed_actions: [] }, ['Stop download', 'Delete']],
  ['no link yet', { status: 'ready', allowed_actions: ['unrestrict'] }, ['Generate link', 'Delete']],
]

const onAction = vi.fn(async () => undefined)
const onDeleteRequest = vi.fn()
const show = (over: Partial<RealJob>) => render(
  <JobDetailsSheet job={job(over)} actionPending={null} actionError={null}
    onClose={() => undefined} onAction={onAction} onDeleteRequest={onDeleteRequest} />)
const offered = () => screen.getAllByRole('button')
  .map((b) => (b.getAttribute('aria-label') ?? b.textContent ?? '').trim())
  .filter((name) => !['Close', 'Open Links'].includes(name))
const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }))

afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('actions offered for each job', () => {
  it.each(CASES)('%s', (_name, over, expected) => {
    show(over)
    expect(offered().sort()).toEqual([...expected].sort())
  })
})

describe('what an action sends', () => {
  it.each([
    ['Start', { status: 'created' as const, allowed_actions: ['start'] }, 'start'],
    ['Restart', { status: 'failed' as const, allowed_actions: ['restart'] }, 'restart'],
    ['Cancel', { status: 'downloading' as const, allowed_actions: ['cancel'] }, 'cancel'],
    ['Refresh', { status: 'downloading' as const, allowed_actions: ['refresh'] }, 'refresh'],
    ['Select all files', { status: 'waiting_files_selection' as const, allowed_actions: ['select_files'] }, 'select_files'],
    ['Generate link', { status: 'ready' as const, allowed_actions: ['unrestrict'] }, 'unrestrict'],
  ])('%s', (label, over, action) => {
    show(over)
    press(label)
    expect(onAction).toHaveBeenCalledWith(action, 'job-1')
  })

  it('sends to the only destination without asking', () => {
    show({ active_real_destination_configs: [destination('d1')] })
    press('Send')
    expect(onAction).toHaveBeenCalledWith('send_to_destination', 'job-1', { destination_config_id: 'd1' })
  })

  it('asks which destination when there are several', () => {
    show({ active_real_destination_configs: two })
    press('Send')
    expect(onAction).not.toHaveBeenCalled()
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'd2' } })
    press('Confirm')
    expect(onAction).toHaveBeenCalledWith('send_to_destination', 'job-1', { destination_config_id: 'd2' })
  })

  it('resends to the same destination and can pick the other one', () => {
    show({ ...atNas, sent_to_destination: true, allowed_actions: ['resend'], active_real_destination_configs: two })
    press('Resend')
    expect(onAction).toHaveBeenCalledWith('resend', 'job-1', { destination_config_id: 'd1' })
    press('Other dest')
    expect(onAction).toHaveBeenCalledWith('send_to_destination', 'job-1', { destination_config_id: 'd2' })
  })

  it('clones with the other provider, asking only if there are several', () => {
    const failed = { status: 'failed' as const, can_clone_with_other_provider: true }
    show({ ...failed, active_provider_configs: [provider('p1'), provider('p2')] })
    press('Clone')
    expect(onAction).toHaveBeenCalledWith('clone_with_provider', 'job-1', { provider_config_id: 'p2' })
    cleanup()
    onAction.mockClear()
    show({ ...failed, active_provider_configs: [provider('p1'), provider('p2'), provider('p3')] })
    press('Clone')
    expect(onAction).not.toHaveBeenCalled()
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'p3' } })
    press('Confirm')
    expect(onAction).toHaveBeenCalledWith('clone_with_provider', 'job-1', { provider_config_id: 'p3' })
  })

  it('stops a local download and asks before deleting', () => {
    show({ destination_name: 'local', destination_type: 'local', destination_status: 'downloading', status: 'downloaded' })
    press('Stop download')
    expect(onAction).toHaveBeenCalledWith('cancel_local_download', 'job-1')
    press('Delete')
    expect(onDeleteRequest).toHaveBeenCalledWith('job-1')
  })

  it('unlocks one file of a job with a link per file', () => {
    show({ output_mode: 'per_file', status: 'ready', output_links: [{ url: 'https://x/a', filename: 'a.mkv', file_id: 7 }] })
    fireEvent.click(screen.getByRole('tab', { name: 'Links' }))
    press('Regenerate a.mkv')
    expect(onAction).toHaveBeenCalledWith('unrestrict_file', 'job-1', { file_id: 7 })
  })
})
