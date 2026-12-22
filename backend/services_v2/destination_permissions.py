"""The single rule deciding whether a user may use a destination.

It is applied to the destination that was actually resolved, and always reads
the user again from the database: a permission is never cached.
"""

LOCAL_NOT_ALLOWED_MESSAGE = "Local space is not allowed for this account."
UNAVAILABLE_MESSAGE = "Destination permissions could not be checked. Please retry later."


class DestinationPermissionError(Exception):
    """Permanent refusal: retrying without an administrator change cannot help.

    Deliberately not a PermissionError, which means a filesystem failure to
    the destination error classifier.
    """

    def __init__(self, message: str, message_key: str):
        super().__init__(message)
        self.message_key = message_key


class DestinationPermissionUnavailableError(Exception):
    """Temporary failure: nothing is authorized, and a later attempt may work."""

    def __init__(self, message: str = UNAVAILABLE_MESSAGE):
        super().__init__(message)


class DestinationPermissions:
    def __init__(self, user_repository):
        self.user_repository = user_repository

    def ensure_allowed(self, user_id: str, destination_type: str) -> None:
        if destination_type != "local":
            return

        user = self._read_user(user_id)

        if user is None or not user.can_use_local_space:
            raise DestinationPermissionError(
                LOCAL_NOT_ALLOWED_MESSAGE,
                "destination.message.local.not_allowed",
            )

    def _read_user(self, user_id: str):
        try:
            return self.user_repository.get_by_id(user_id)
        except Exception as exc:
            raise DestinationPermissionUnavailableError() from exc
