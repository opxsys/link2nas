# Known issues

## The session inactivity timeout is not enforced

Found during the beta.10 performance work (December 2026). Present since at
least beta.9; not changed by it. To be handled as a separate change.

**What is expected.** Admin > Security > *Session inactivity* (5 to 1440
minutes, default 30) signs out a session left unused for that long.

**What happens.** Nothing expires. The value is stored and returned to the
browser (`session_inactivity_minutes` in the login responses and
`GET /api/v2/me`), but no code applies it:

- a login token (`ApiToken`) has no expiry and no last-use date;
- the server only deactivates it on sign-out;
- the interface has no inactivity timer.

**Impact.** A token stays valid until its owner signs out. A copied token, or a
browser left open on a shared machine, keeps its access. Disabled and expired
accounts are still refused.

**Until it is fixed.** Sign out on shared machines. Disabling the account ends
its access.

**For the fix.** Record the last use on the server and refuse older tokens there;
a browser timer alone would not protect the token. Decide first what counts as
use: an open tab polls the API by itself (every 5 or 30 seconds while visible),
so polling must not keep a session alive. API keys used by Prowlarr and
qBittorrent clients are a different table and must not be affected.
