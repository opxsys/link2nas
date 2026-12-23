"""The single rule deciding whether a user may use a destination.

It is applied to the destination that was actually resolved, and always reads
the user again from the database: a permission is never cached.
"""

from datetime import UTC, datetime

LOCAL_NOT_ALLOWED_MESSAGE = "Local space is not allowed for this account."
ACCOUNT_DISABLED_MESSAGE = "This account is disabled."
ACCOUNT_EXPIRED_MESSAGE = "This account has expired."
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


def _is_expired(raw) -> bool:
    if not raw:
        return False

    try:
        expires_at = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return True  # An unreadable expiry date authorizes nothing.

    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)

    return expires_at <= datetime.now(UTC)


class DestinationPermissions:
    def __init__(self, user_repository):
        self.user_repository = user_repository

    def ensure_allowed(self, user_id: str, destination_type: str) -> None:
        # Account state applies to every destination, not only the local one.
        user = self.ensure_account_active(user_id)

        if destination_type == "local" and not user.can_use_local_space:
            raise DestinationPermissionError(
                LOCAL_NOT_ALLOWED_MESSAGE,
                "destination.message.local.not_allowed",
            )

    def ensure_account_active(self, user_id: str):
        """Return the user, freshly read, or raise when they may not act."""
        user = self._read_user(user_id)

        if user is None or not user.is_active:
            raise DestinationPermissionError(
                ACCOUNT_DISABLED_MESSAGE,
                "destination.message.account.disabled",
            )

        if _is_expired(user.account_expires_at):
            raise DestinationPermissionError(
                ACCOUNT_EXPIRED_MESSAGE,
                "destination.message.account.expired",
            )

        return user

    def _read_user(self, user_id: str):
        try:
            return self.user_repository.get_by_id(user_id)
        except Exception as exc:
            raise DestinationPermissionUnavailableError() from exc
