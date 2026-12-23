import json
import logging
import time
from rq import Queue, Worker

from app import create_app
from config import Settings
from backend.services_v2.redis_connection import build_redis_connection
from backend.services_v2.job_service import now
from backend.services_v2.destinations.local_destination import LocalDownloadCancelled
from backend.services_v2.job_support.destination_error import apply_destination_failure
from backend.services_v2.job_support.destination_refusal import (
    DESTINATION_REFUSALS,
    mark_destination_refused,
)
from backend.services_v2.destination_permissions import (
    DestinationPermissionError,
    DestinationPermissionUnavailableError,
)

logger = logging.getLogger(__name__)


def _is_cancel_requested(job) -> bool:
    return str(job.destination_status or "").strip().lower() in {
        "cancel_requested",
        "cancelled",
    }


def _refuse_download(job_repository, job, exc) -> None:
    mark_destination_refused(job, exc)
    job.sent_to_destination = False
    job_repository.update_destination_state(job)


def _postpone_download(job_repository, job, exc) -> None:
    """Permissions could not be read: download nothing, leave the job retryable."""
    logger.warning("Local download postponed for job %s: %s", job.id, exc)
    job.destination_status = "pending"
    job.destination_message = str(exc)
    job.destination_message_key = "destination.message.permission_unavailable"
    job.destination_message_params = None
    job.sent_to_destination = False
    job.updated_at = now()
    job_repository.update_destination_state(job)


def perform_local_download_job(user_id: str, job_id: str, destination_config_id: str | None = None):
    app = create_app()

    with app.app_context():
        job_repository = app.config["JOB_REPOSITORY_V2"]
        destination_factory = app.config["USER_DESTINATION_FACTORY_V2"]

        job = job_repository.get_by_id(user_id, job_id)
        if not job:
            logger.info("Ignoring task for deleted job %s task=local_download", job_id)
            return

        if _is_cancel_requested(job):
            job.destination_status = "cancelled"
            job.destination_message = "Local download cancelled"
            job.destination_message_key = "destination.message.local.cancelled"
            job.destination_message_params = None
            job.sent_to_destination = False
            job.updated_at = now()
            job_repository.update_destination_state(job)
            return

        output_links = json.loads(job.output_links_json or "[]")
        if not isinstance(output_links, list) or not output_links:
            raise ValueError("Invalid output links")

        try:
            resolved = destination_factory.resolve_destination_for_user(
                user_id=user_id,
                destination_config_id=destination_config_id or job.destination_config_id,
                destination_name=job.destination_name if not destination_config_id else None,
            )
        except DESTINATION_REFUSALS as exc:
            _refuse_download(job_repository, job, exc)
            return
        except DestinationPermissionUnavailableError as exc:
            _postpone_download(job_repository, job, exc)
            return

        if resolved.name != "local":
            raise ValueError("Local download worker only handles local destination")

        job.destination_config_id = resolved.destination_config_id
        job.destination_name = resolved.name
        job.destination_profile_name = resolved.destination_profile_name
        job.send_to_destination = True
        job.destination_status = "downloading"
        job.destination_message = "Downloading to local destination"
        job.destination_message_key = "destination.message.local.downloading"
        job.destination_message_params = None
        job.destination_progress = 0
        job.destination_last_attempt = now()
        job.updated_at = now()
        job.error_message = None
        job_repository.update_destination_state(job)

        def cancel_check() -> bool:
            latest = job_repository.get_by_id(user_id, job_id)
            return latest is None or _is_cancel_requested(latest)

        required_bytes = resolved.destination._required_bytes(output_links)

        downloaded_total = 0
        last_progress_update = 0.0


        def progress_callback(chunk_size, file_downloaded, file_total):
            nonlocal downloaded_total, last_progress_update, job


            downloaded_total += int(chunk_size or 0)

            if required_bytes <= 0:
                return

            progress = int((downloaded_total / required_bytes) * 100)
            progress = max(0, min(progress, 99))

            current_time = time.time()

            if progress <= int(job.destination_progress or 0):
                return            

            if current_time - last_progress_update < 1.0 and progress < 99:
                return

            latest = job_repository.get_by_id(user_id, job_id)
            if not latest:
                return

            if _is_cancel_requested(latest):
                raise LocalDownloadCancelled("Local download cancelled")

            latest.destination_progress = progress
            latest.destination_status = "downloading"
            latest.destination_message = f"Downloading to local destination ({progress}%)"
            latest.destination_message_key = "destination.message.local.downloading_progress"
            latest.destination_message_params = json.dumps({"progress": progress})
            latest.updated_at = now()


            job_repository.update_destination_state(latest)


            job = latest
            last_progress_update = current_time

        try:
            # Read again immediately before writing. A download that has started
            # is not interrupted by a later revocation.
            destination_factory.ensure_allowed(user_id, resolved.name)

            result = resolved.destination.send(
                output_links,
                cancel_check=cancel_check,
                progress_callback=progress_callback,
            ) or {}

            job = job_repository.get_by_id(user_id, job_id)
            if not job:
                return

            if _is_cancel_requested(job):
                raise LocalDownloadCancelled("Local download cancelled")

            job.status = "completed"
            job.sent_to_destination = True
            job.sent_to_destination_at = now()
            job.destination_progress = 100
            job.destination_status = "sent"
            job.destination_message = "Sent to local destination"
            job.destination_message_key = "destination.message.local.sent"
            job.destination_message_params = None
            job.destination_path = result.get("destination_path") or job.destination_path
            job.completed_at = job.completed_at or now()
            job.updated_at = now()
            job.error_message = None
            job_repository.update_destination_state(job)

        except LocalDownloadCancelled:
            job = job_repository.get_by_id(user_id, job_id)
            if not job:
                return

            job.destination_status = "cancelled"
            job.destination_message = "Local download cancelled"
            job.destination_message_key = "destination.message.local.cancelled"
            job.destination_message_params = None
            job.sent_to_destination = False
            job.send_to_destination = False
            job.destination_progress = 0
            job.updated_at = now()
            job_repository.update_destination_state(job)

        except DestinationPermissionError as exc:
            job = job_repository.get_by_id(user_id, job_id)
            if job:
                _refuse_download(job_repository, job, exc)

        except DestinationPermissionUnavailableError as exc:
            job = job_repository.get_by_id(user_id, job_id)
            if job:
                _postpone_download(job_repository, job, exc)

        except Exception as exc:
            job = job_repository.get_by_id(user_id, job_id)
            if not job:
                logger.info("Skipping destination failure: job was deleted during local download job_id=%s", job_id)
                return

            apply_destination_failure(job, exc)
            job_repository.update_destination_state(job)
            raise

def main() -> None:

    settings = Settings()

    app = create_app()

    with app.app_context():
        app_settings_service = app.config["APP_SETTINGS_SERVICE_V2"]
        local_worker_settings = app_settings_service.get_local_download_worker_settings()

    if not bool(local_worker_settings.get("enabled", True)):
        print("[V2_LOCAL_DOWNLOAD_WORKER_DISABLED] downloads.local_worker.enabled=false")
        return

    print(
        "[V2_LOCAL_DOWNLOAD_WORKER_START] "
        f"queue={settings.RQ_LOCAL_DOWNLOAD_QUEUE_NAME} "
        f"max_concurrent_downloads={local_worker_settings.get('max_concurrent_downloads')} "
        f"poll_interval_seconds={local_worker_settings.get('poll_interval_seconds')}"
    )

    redis_conn = build_redis_connection(settings, decode_responses=False)

    queue = Queue(settings.RQ_LOCAL_DOWNLOAD_QUEUE_NAME, connection=redis_conn)
    worker = Worker([queue], connection=redis_conn)
    worker.work()


if __name__ == "__main__":
    main()
