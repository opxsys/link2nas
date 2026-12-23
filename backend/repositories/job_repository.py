from abc import ABC, abstractmethod

from backend.models.job import Job, StatusSummary


class JobRepository(ABC):
    @abstractmethod
    def create(self, job: Job) -> None: ...

    @abstractmethod
    def get_by_id(self, user_id: str, job_id: str) -> Job | None: ...

    @abstractmethod
    def list_for_user(self, user_id: str, statuses: list[str] | None = None) -> list[Job]: ...

    @abstractmethod
    def summarize_for_user(self, user_id: str) -> list[StatusSummary]: ...

    @abstractmethod
    def group_for_list(self, user_id: str, search: str) -> list[tuple[str, str, str, int]]: ...

    @abstractmethod
    def has_active_jobs(self, user_id: str, recent_since: str) -> bool: ...

    @abstractmethod
    def count_finished_between(self, user_id: str, since: str, until: str) -> tuple[int, int]:
        ...

    @abstractmethod
    def page_for_list(self, user_id: str, search: str, *, statuses: list[str] | None, provider: str,
                      destination: str, sort: str, descending: bool, limit: int, offset: int) -> list[dict]: ...

    @abstractmethod
    def get_existing_by_source(
        self,
        user_id: str,
        source_type: str,
        source_value: str,
        provider_config_id: str | None = None,
        provider_name: str | None = None,
    ) -> Job | None: ...

    @abstractmethod
    def update_provider_state(self, job: Job) -> None: ...

    @abstractmethod
    def update_refresh_state(self, job: Job) -> None: ...

    @abstractmethod
    def update_after_select_files(self, job: Job) -> None: ...
    @abstractmethod
    def record_provider_failure(self, job: Job, fingerprint: str, *, terminal: bool) -> tuple[bool, bool]: ...

    @abstractmethod
    def update_unrestrict_state(self, job: Job) -> None: ...

    @abstractmethod
    def update_destination_state(self, job: Job) -> None: ...

    @abstractmethod
    def update_full_reset(self, job: Job) -> None: ...

    @abstractmethod
    def update_status_state(self, job: Job) -> None: ...

    @abstractmethod
    def delete(self, user_id: str, job_id: str) -> None: ...
