<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/19-depannage-faq-limites.md)

← Previous: [18. Single-user and multi-user modes](18-single-multi-user.md)
<!-- nav:end -->

# 19. Troubleshooting, FAQ and known limitations

*Link2NAS user guide — covers version v3.7.0-beta.11*

## Where to look first

1. The job itself: its detail shows the error message, its events and the **Technical** tab ([chapter 7](07-tracking-jobs.md)).
2. **Admin**, **Events** and **Diagnostics** sections, and the **System state** page ([chapter 17](17-announcements-status-diagnostics.md)) — reserved for the **Super admin**.
3. The server logs, for example `docker compose logs`, with your Compose file.

Installation and start-up problems are covered in the [troubleshooting documentation](../../TROUBLESHOOTING.md).

## Frequently asked questions

### My jobs no longer progress, or a transfer stays “Queued”

Check that the background services are running (`scheduler`, `worker` and, for server storage, `local-download-worker`). Check also that the orchestrator is enabled ([chapter 15](15-instance-settings.md#runtime)).

### A job fails as soon as it is created

Check the provider: key still valid, subscription not expired ([chapter 4](04-providers-destinations.md)).

### Sending to the NAS fails

Test the destination. The folder must start with a shared folder that already exists on the NAS, and the account must have the rights ([chapter 4](04-providers-destinations.md)).

### The job is **Completed** but the file is not on the NAS yet

With Synology, “Completed” means that the tasks have been created in Download Station, which then downloads at its own pace.

### A link no longer works

Provider links expire. Click **Regenerate** ([chapters 6](06-links-only-mode.md) and [7](07-tracking-jobs.md)).

### I forgot my password

Use **Forgot password?** on the sign-in page, if e-mail sending is set up. Otherwise, ask an administrator for a reset link ([chapters 12](12-signing-in.md) and [14](14-users-and-permissions.md)).

### I do not receive the e-mails

An administrator must check the SMTP configuration with the test e-mail ([chapter 16](16-sso-email-notifications.md#e-mails)). Look in the spam folder too.

### Server storage is not offered

The **Can use local space** right is needed ([chapter 14](14-users-and-permissions.md)). In single-user mode it cannot be granted.

### Prowlarr cannot reach Link2NAS

The URL Base to enter in Prowlarr is `/qbittorrent` ([chapter 11](11-qbittorrent-integration.md)).

### The job list is full of old items

An administrator can run the cleanup ([chapter 15](15-instance-settings.md#cleanup)). It is not automatic.

## After an update from beta.10

Check the names and expiry dates of your providers: beta.10 could erase them.

## Known limitations of beta.11

Link2NAS is a beta version here.

### Jobs

- A `.torrent` job that was never started is listed under its identifier.
- Just after the start, the status may read “Started”, untranslated, for a few seconds.
- A failure while sending to a destination, right after the start, can be reported as a provider error.
- A torrent rejected by Real-Debrid can stay “Downloading”.
- The **Technical** tab shows the output mode and the provider status as raw codes.
- The **Destination** tab shows the failure message in English.

### Accounts and settings

- A super admin can remove their own rights, or disable their account, from the **Edit** window: nothing requires one to remain.
- In single-user mode, only the Synology NAS is available as a destination.
- Password rules show only when a password is refused.
- Turning off **Auto-unrestrict links** does not stop links from being prepared when a job is refreshed.
- The public page of a personal space is in French only.
- The Prowlarr guide of the settings gives a wrong URL Base: use `/qbittorrent`.

### Integrations

- Notification events are written in English: Gotify, webhooks and event e-mails receive them that way.
- With `WEB_CONCURRENCY` above 1, adding a Prowlarr result can be refused as expired.
- An API client that saves a provider profile without `name` or `account_expires_at` resets them.

### Browsers

- The full layout needs Chrome or Edge 105, Firefox 110 or Safari 16. On slightly older versions, the job list shows only names and statuses.
- The interface has not been tried with a screen reader.

The up-to-date list is in the [known issues](../../KNOWN_ISSUES.md) of the project.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/19-depannage-faq-limites.md)

← Previous: [18. Single-user and multi-user modes](18-single-multi-user.md)
<!-- nav:end -->
