# Known issues

Present in `v3.7.0-beta.10` and `v3.7.0-beta.11`. Details and possible fixes are in the [backlog](BACKLOG.md).

- A `.torrent` job that was never started is listed under its identifier.
- A failure while sending to a destination, right after the start, can be reported as a provider error.
- With `WEB_CONCURRENCY` above 1, adding a Prowlarr result can be refused as expired.
- API clients that save a provider profile without `name` or `account_expires_at` reset them.
- Password rules show only when a password is refused.
- Turning off “Auto-unrestrict links” does not stop links from being prepared when a job is refreshed.
- Notification events are written in English by the server.
- Just after a job starts, its status reads “Started”, untranslated, for a few seconds.
- In single-user mode, local storage cannot be allowed: only the Synology destination is available.
- The Technical tab of a job shows the output mode and the provider status as raw codes.
- The Destination tab of a job shows the failure message in English.
- The public page of a personal space is in French only.
- A torrent that Real-Debrid rejects (`magnet_error`, `virus`) can stay “Downloading”.
- The Prowlarr setup guide in the settings gives a wrong URL Base: use `/qbittorrent`, not `/api/qbt`.
- A super admin can remove their own rights, or disable their account, from the Edit window: nothing keeps at least one super admin.
