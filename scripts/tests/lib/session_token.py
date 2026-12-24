"""Sessions of the throwaway instance, aged without waiting.

  python session_token.py new <user>              prints the token of a session opened now
  python session_token.py age <token> <minutes>   last activity that long ago
  python session_token.py state <token>           prints "active <seconds idle>" or "closed"
"""
import sys
import uuid
from datetime import UTC, datetime, timedelta

from guard import BACKEND  # noqa: F401  (refuses anything but a throwaway instance)

from backend.models.api_token import ApiToken
from backend.repositories.factory import build_repositories
from config import Settings


def main(command: str, value: str, minutes: str = "0") -> None:
    tokens = build_repositories(Settings()).api_token_repository
    now = datetime.now(UTC)
    if command == "new":
        token = f"session-{uuid.uuid4().hex}"
        tokens.create(ApiToken(id=str(uuid.uuid4()), user_id=value, token=token, label="ui test",
                               is_active=True, created_at=now.isoformat(), updated_at=now.isoformat()))
        print(token)
        return
    found = tokens.get_active_by_token(value)
    if command == "age":
        tokens.touch(found.id, (now - timedelta(minutes=float(minutes))).isoformat())
    elif found is None:
        print("closed")
    else:
        print("active", int((now - datetime.fromisoformat(found.last_activity_at or found.created_at)).total_seconds()))


main(*sys.argv[1:4])
