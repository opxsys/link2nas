# Known issues

Present in `v3.7.0-beta.10` and `v3.7.0-beta.11`. Details and possible fixes are in the [backlog](BACKLOG.md).

- A `.torrent` job that was never started is listed under its identifier.
- A failure while sending to a destination, right after the start, can be reported as a provider error.
- With `WEB_CONCURRENCY` above 1, adding a Prowlarr result can be refused as expired.
- API clients that save a provider profile without `name` or `account_expires_at` reset them.
- Password rules show only when a password is refused.
- Notification events are written in English by the server.
