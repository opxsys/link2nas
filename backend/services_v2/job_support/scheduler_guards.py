import logging

from backend.services_v2.destination_factory import DestinationConfigNotFoundError
from backend.services_v2.destination_permissions import (
    DestinationPermissionError,
    DestinationPermissionUnavailableError,
    DestinationPermissions,
)

logger = logging.getLogger(__name__)


class ProviderCallGate:
    """Say whether the scheduler may call a provider on behalf of a user.

    Nothing is written to the job: it is simply left alone, and picked up again
    once the account is reactivated. Create one gate per scheduler cycle.
    """

    def __init__(self, user_repository):
        self.permissions = DestinationPermissions(user_repository)
        self._blocked: set[str] = set()

    def allows(self, user_id: str) -> bool:
        if user_id in self._blocked:
            return False

        try:
            self.permissions.ensure_account_active(user_id)
        except (DestinationPermissionError, DestinationPermissionUnavailableError) as exc:
            logger.info("[V2_SCHEDULER_ACCOUNT_SKIP] user_id=%s reason=%s", user_id, exc)
            self._blocked.add(user_id)
            return False

        return True


def fail_jobs_queued_for_a_deleted_profile(job_service, destination_config_repository) -> int:
    """Fail queued jobs whose destination profile no longer exists.

    No worker will ever finish them. A failing database raises here, before
    anything is written, so an outage is never mistaken for a deletion.
    """
    repository = job_service.job_repository
    failed = 0

    for queued in repository.list_queued_for_destination():
        config_id = queued.destination_config_id

        if not config_id or destination_config_repository.get_by_id(queued.user_id, config_id):
            continue

        # Read again: the job may have been sent elsewhere in the meantime.
        job = repository.get_by_id(queued.user_id, queued.id)
        if job is None or job.destination_status != "queued" or job.destination_config_id != config_id:
            continue

        job_service._record_destination_refusal(
            job, DestinationConfigNotFoundError("Destination config not found")
        )
        failed += 1

    return failed
