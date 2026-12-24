// Maps the side panel's actions to the API calls.
import {
  startJob, cancelJob, restartJob, refreshJob,
  selectJobFiles, unrestrictJob, unrestrictJobFile,
  sendToDestination, resendToDestination, cancelLocalDownload,
} from '@/api/jobs'
import type { RealJob } from '@/api/jobs'

export type JobActionPayload = {
  destination_config_id?: string
  provider_config_id?: string
  file_id?: string | number
}

export function runJobAction(
  action: string,
  jobId: string,
  payload: JobActionPayload | undefined,
  missingFileId: string,
): Promise<RealJob> {
  const destination = { destination_config_id: payload?.destination_config_id }
  switch (action) {
    case 'start': return startJob(jobId)
    case 'cancel': return cancelJob(jobId)
    case 'restart': return restartJob(jobId)
    case 'refresh': return refreshJob(jobId)
    case 'select_files': return selectJobFiles(jobId, 'all')
    case 'unrestrict': return unrestrictJob(jobId)
    case 'unrestrict_file':
      if (payload?.file_id === undefined) throw new Error(missingFileId)
      return unrestrictJobFile(jobId, payload.file_id)
    case 'send_to_destination': return sendToDestination(jobId, destination)
    case 'resend': return resendToDestination(jobId, destination)
    case 'cancel_local_download': return cancelLocalDownload(jobId)
    default: throw new Error(`Unsupported action: ${action}`)
  }
}
