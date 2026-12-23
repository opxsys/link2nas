import logging

from backend.utils.time import utc_now_iso as now
from backend.models.job import Job
from backend.services_v2.destination_factory import (
    DestinationConfigDisabledError,
    DestinationConfigNotFoundError,
)
from backend.services_v2.destination_permissions import DestinationPermissionError

logger = logging.getLogger(__name__)

# A download in one of these states is already owned by a worker: a refused
# request must not overwrite its progress.
_IN_FLIGHT_STATUSES = frozenset({"queued", "sending", "downloading", "cancel_requested"})


# Errors that a later attempt cannot fix on its own. Anything else, such as an
# unreachable database, is temporary and must not be recorded as a failure.
DESTINATION_REFUSALS = (
    DestinationPermissionError,
    DestinationConfigNotFoundError,
    DestinationConfigDisabledError,
)


def refusal_concerns_job(job: Job, requested_config_id: str | None) -> bool:
    """True when the refused destination is the one this job is waiting to send to."""
    return bool(
        job.send_to_destination
        and not job.sent_to_destination
        and requested_config_id in (None, job.destination_config_id)
        and str(job.destination_status or "").strip().lower() not in _IN_FLIGHT_STATUSES
    )


def mark_destination_refused(job: Job, exc) -> None:
    """Final until someone acts: the scheduler skips failed destinations.

    The job keeps its status and destination, so it can be sent again by hand
    once the permission is restored.
    """
    logger.warning("Destination refused for job %s: %s", job.id, exc)
    timestamp = now()
    job.destination_status = "failed"
    job.destination_message = str(exc)
    job.destination_message_key = exc.message_key
    job.destination_message_params = None
    job.destination_last_attempt = timestamp
    job.updated_at = timestamp
