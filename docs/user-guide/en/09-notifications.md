<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/09-notifications.md)

← Previous: [8. Prowlarr search](08-prowlarr-search.md) · Next: [10. API keys](10-api-keys.md) →
<!-- nav:end -->

# 9. Notifications

*Link2NAS user guide — covers version v3.7.0-beta.11*

Link2NAS can warn you by e-mail, with Gotify or through a webhook. You need two things: a channel, which says where to send, and a rule, which says what to send. Without a rule, nothing is sent. Everything is set in **Settings**, **Notifications** section.

<img src="../images/en/09-notifications/01-settings.webp" alt="Notifications section: the Gotify and webhook channels with their Edit, Test and Delete buttons, then the notification rules" width="760">

## Create a channel

Click **Add channel**, give a **Name** and choose the **Channel type**.

| Type | To fill in | Notes |
|---|---|---|
| **Email** | Nothing required; **Recipient override** if needed | Without a recipient, the e-mail of your account. Requires the administrator to have set up e-mail sending |
| Gotify | **Server URL** and **App token** | The priority follows the severity of the event |
| Webhook | The URL to call, the **Method** (POST or PUT) and, if needed, **Headers (JSON)** | See the format below |

<img src="../images/en/09-notifications/02-add-channel.webp" alt="Add channel window for a Gotify channel: name, channel type, server URL, app token and Enabled box" width="448">

Save, then click **Test**: a trial message is sent at once.

Deleting a channel also deletes the rules that use it; Link2NAS warns you.

## Create a rule

Click **Add rule** and choose:

- the **Channel**;
- the **Minimum severity**: **Info**, **Warning**, **Error** or **Critical**;
- the **Event types**; none ticked means all;
- the **Rate limit per hour**; 0 means no limit.

Event types are shown under their technical name:

| Type | Sent when… |
|---|---|
| `job.created` | a job is created |
| `job.started` | the provider has taken it |
| `job.ready` | the provider has finished |
| `job.links_ready` | the links are ready |
| `job.completed` | the files have been handed to the destination |
| `job.cancelled` | the job is cancelled |
| `provider.failed` | the provider reports an error |
| `destination.failed` | the transfer fails |

## Follow the sendings

The **My Notifications** page, opened from the menu, sums up your rules, the events of the day and the failed or pending deliveries. Under **Recent Events**, each sending has its state: **Sent**, **Pending**, **Retrying**, **Failed** or **Expired**. A failed sending is tried again; an event that is too old, according to the setting of the administrator, is no longer sent and becomes **Expired**.

<img src="../images/en/09-notifications/03-my-notifications.webp" alt="My Notifications page: counters, enabled rules, recent events with their state and sending of a test notification" width="853">

## Format of a webhook

Link2NAS sends a JSON object and expects a `2xx` answer within 8 seconds. The main fields are `app` (always `link2nas`), `type`, `severity`, `title`, `message`, `job_id`, `status`, `created_at` and `payload`, which completes the event.

## Known limits

- The titles and messages sent to your channels are written in English, whatever your language. The **My Notifications** page shows them in your language.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/09-notifications.md)

← Previous: [8. Prowlarr search](08-prowlarr-search.md) · Next: [10. API keys](10-api-keys.md) →
<!-- nav:end -->
