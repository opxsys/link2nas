<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/15-reglages-instance.md)

← Previous: [14. Users and permissions](14-users-and-permissions.md) · Next: [16. SSO, identity proxy, email and notifications](16-sso-email-notifications.md) →
<!-- nav:end -->

# 15. Instance settings

*Link2NAS user guide — covers version v3.7.0-beta.11*

The **Admin** page is reserved for the **Super admin**. Its sections are grouped in four parts: people, access, services and instance. The **Overview** sums up the state of the instance and the accounts.

<img src="../images/en/15-instance-settings/01-overview.webp" alt="Admin overview: menu of sections on the left, state of the systems, number of accounts and configuration of the instance" width="853">

Users are described in [chapter 14](14-users-and-permissions.md), sign-in, e-mails and notification delivery in [chapter 16](16-sso-email-notifications.md), announcements and diagnostics in [chapter 17](17-announcements-status-diagnostics.md). Each form has its own save button.

## General

**App name** and **Tagline** customise the interface. **Public base URL** is used for invitation links and e-mails: enter the address that your users type. When empty, the address of the request is used.

## Security

| Setting | Initial value |
|---|---|
| **Invitation token** | 48 hours |
| **Password reset token** | 2 hours |
| **Magic login token** | 15 minutes |
| **Email verification token** | 24 hours |
| **Session inactivity** | 30 minutes; 0 disables it |
| **Minimum length** of the password | 10 characters |

You can also require an uppercase letter, a lowercase letter, a number or a special character. The **Rate limits** tab shows the counters that slow down repeated attempts; resetting them unblocks a person.

<img src="../images/en/15-instance-settings/02-security.webp" alt="Security section: lifetimes of links and sessions, and password policy" width="760">

## Cooldowns

The **Restart Cooldowns** set the time to wait before a cancelled job can be run again: 10 seconds by default, 60 for Real-Debrid and 8 for AllDebrid.

## Runtime

Three background tasks move the instance forward. All are enabled at the start.

| Task | Role |
|---|---|
| **Jobs Orchestrator** | Refreshes jobs, prepares links and sends to the destination |
| **Local Download Worker** | Downloads to the server storage |
| **Notification Dispatcher** | Delivers notifications to the channels |

<img src="../images/en/15-instance-settings/03-runtime.webp" alt="Runtime section: the three background tasks with their activation, interval, last run and the options of the orchestrator" width="760">

Disabling the orchestrator or **Auto-refresh links** freezes the jobs: they no longer progress by themselves. When in doubt, keep the initial values.

## Prowlarr API

A global Prowlarr configuration serves every account that has none of its own: enable it, enter the address and the key, then test the connection (see [chapter 8](08-prowlarr-search.md)). It gives all these accounts the indexers of that Prowlarr.

## Cleanup

The cleanup removes old records from Link2NAS. It does not touch files already transferred.

| Item | Initial retention |
|---|---|
| **Completed jobs** and **Failed jobs** | 30 days |
| **Cancelled jobs** | 15 days |
| **Expired tokens** and **Temp torrent files** | 7 days |

It is not automatic: click **Run cleanup now**. The `CLEANUP_ENABLED` variable can forbid it.

<img src="../images/en/15-instance-settings/04-cleanup.webp" alt="Cleanup section: retention periods and the Run cleanup now button" width="760">

## Events

**System Events** lists the alerts raised by the instance itself.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/15-reglages-instance.md)

← Previous: [14. Users and permissions](14-users-and-permissions.md) · Next: [16. SSO, identity proxy, email and notifications](16-sso-email-notifications.md) →
<!-- nav:end -->
