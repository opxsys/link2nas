// Made-up jobs for parity-jobs.mjs: one for each situation that changes what a
// job offers (status, allowed actions, destination, providers, links).

const provider = (id, type, name) => ({ id, provider_type: type, name })
const destination = (id, type, name) => ({ id, destination_type: type, name })
const PROVIDERS = [provider('p1', 'alldebrid', 'AllDebrid essai'), provider('p2', 'realdebrid', 'Real-Debrid essai')]
const MORE_PROVIDERS = [...PROVIDERS, provider('p3', 'alldebrid', 'Secours')]
const LOCAL = destination('d1', 'local', 'Disque essai')
const NAS = destination('d2', 'synology', 'NAS essai')

const url = (name) => `https://exemple.test/dl/${name}`
const file = (id, name, ready = true) => ({
  id, path: `/dossier/${name}`, filename: name, bytes: 1000 * id, filesize: 1000 * id,
  debrid_link: `https://exemple.test/debrid/${name}`, download_url: ready ? url(name) : null,
})
const perFile = (...files) => ({
  output_mode: 'per_file', files, download_url: null, debrid_link: null,
  output_links: files.filter((f) => f.download_url).map((f) => ({ url: f.download_url, filename: f.filename, file_id: f.id })),
})
const single = { output_mode: 'single', files: [], download_url: url('entier.mkv'), debrid_link: 'https://exemple.test/debrid/entier', output_links: [{ url: url('entier.mkv'), filename: 'entier.mkv' }] }
const nothing = { output_mode: null, files: [], download_url: null, debrid_link: null, output_links: [] }
const to = (config) => ({ destination_config_id: config.id, destination_type: config.destination_type, destination_name: config.destination_type, destination_profile_name: config.name })

const BASE = {
  source_type: 'magnet', progress: 40, filesize: 3000, provider_config_id: 'p1', provider_name: 'alldebrid',
  provider_type: 'alldebrid', provider_profile_name: 'AllDebrid essai', provider_available: true,
  destination_config_id: null, destination_name: null, destination_type: null, destination_profile_name: null,
  destination_available: true, send_to_destination: false, sent_to_destination: false, destination_status: null,
  destination_message: null, destination_message_key: null, destination_message_params: null,
  destination_progress: 0, destination_path: null, destination_display_path: null, error_message: null,
  active_provider_configs: PROVIDERS, active_real_destination_configs: [LOCAL, NAS],
  can_clone_with_other_provider: false, can_send_to_other_destination: false, ...nothing,
}

const CASES = [
  ['created', { allowed_actions: ['start', 'cancel', 'delete'], can_clone_with_other_provider: true }],
  ['started', { allowed_actions: ['refresh', 'cancel', 'delete'] }],
  ['waiting_files_selection', { allowed_actions: ['select_files', 'refresh', 'cancel'], files: [file(1, 'a.mkv', false), file(2, 'b.srt', false)] }],
  ['downloading', { allowed_actions: ['refresh', 'cancel'] }],
  ['downloaded', { allowed_actions: ['unrestrict', 'refresh'] }],
  ['ready', { allowed_actions: [], ...perFile(file(1, 'un.mkv'), file(2, 'deux.mkv')), ...to(LOCAL) }],
  ['ready', { allowed_actions: [], ...single }],
  ['ready', { allowed_actions: [], ...single, active_real_destination_configs: [NAS] }],
  ['partially_ready', { allowed_actions: ['refresh'], ...perFile(file(1, 'pret.mkv'), file(2, 'attente.mkv', false)) }],
  ['completed', { allowed_actions: ['resend'], ...single, ...to(LOCAL), sent_to_destination: true, destination_status: 'completed' }],
  ['completed', { allowed_actions: ['resend'], ...single, ...to(NAS), sent_to_destination: true, can_clone_with_other_provider: true, active_provider_configs: MORE_PROVIDERS }],
  ['completed', { allowed_actions: [], ...single, can_clone_with_other_provider: true, active_real_destination_configs: [] }],
  ['completed', { allowed_actions: ['resend'], ...single, ...to(LOCAL), destination_status: 'failed', destination_message: 'Destination send failed' }],
  ['failed', { allowed_actions: ['restart'], can_clone_with_other_provider: true, error_message: 'Provider rejected the magnet' }],
  ['failed', { allowed_actions: ['restart'], can_clone_with_other_provider: true, active_provider_configs: MORE_PROVIDERS, error_message: 'timeout' }],
  ['cancelled', { allowed_actions: ['restart'] }],
  ['sending', { allowed_actions: [], ...single, ...to(LOCAL), destination_status: 'downloading', destination_progress: 30 }],
  ['sending', { allowed_actions: [], ...single, ...to(NAS), destination_status: 'sending', destination_progress: 30 }],
  ['sent', { allowed_actions: [], ...single, ...to(NAS), sent_to_destination: true }],
  ['links_only', { allowed_actions: [], ...single, active_real_destination_configs: [] }],
  ['ready', { allowed_actions: [], source_type: 'direct_link', source_value: 'https://exemple.test/x.zip', output_mode: 'single' }],
]

export function scenarios(template) {
  return CASES.map(([status, changes], index) => {
    const number = String(index + 1).padStart(2, '0')
    const name = `Parite ${number} ${status}`
    return { ...template, ...BASE, id: `parite-${number}`, name, filename: name, status, ...changes }
  })
}

const LIST_FIELDS = ['id', 'name', 'source_type', 'status', 'provider_name', 'provider_profile_name', 'destination_name',
  'destination_profile_name', 'destination_status', 'destination_progress', 'filesize', 'progress', 'created_at', 'updated_at']

export function listPage(jobs) {
  const items = jobs.map((job) => ({
    ...Object.fromEntries(LIST_FIELDS.map((key) => [key, job[key]])), files_count: job.files.length,
  }))
  return {
    items, total: items.length, page: 1, per_page: 50, pages: 1, active: false, sort: 'created_at', order: 'desc',
    facets: { statuses: [], providers: [], destinations: [] },
  }
}
