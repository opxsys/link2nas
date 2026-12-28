<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/17-annonces-etat-diagnostic.md)

← Previous: [16. SSO, identity proxy, email and notifications](16-sso-email-notifications.md) · Next: [18. Single-user and multi-user modes](18-single-multi-user.md) →
<!-- nav:end -->

# 17. Announcements, system status and diagnostics

*Link2NAS user guide — covers version v3.7.0-beta.11*

## Announcements as users see them

Administrators can broadcast messages. Depending on their settings, an announcement appears:

- in a banner at the top of the pages, one at a time, the most severe first;
- on the **Announcements** page, marked **Unread** until you read it.

Click **Mark read**, or **Acknowledge** when a confirmation is asked of you. The cross of the banner only hides it until the page is reloaded.

<img src="../images/en/17-announcements-status-diagnostics/01-banner.webp" alt="Announcements page with a banner at the top: messages from administrators, their severity, and the buttons to mark them read or acknowledge them" width="853">

There are no announcements in single-user mode.

## Publish an announcement

In **Admin**, **Announcements** section, check that the **Announcements system** is enabled, then click **New announcement**.

| Field | Role |
|---|---|
| **Title** and **Body** | The message |
| **Type** | **News**, **Maintenance**, **Incident** or **Security** |
| **Severity** | **Info**, **Warning** or **Critical** |
| **Starts at** and **Ends at** | Display period, optional |
| **Active (visible to users)** | Makes the announcement visible; ticked at the start |
| **Show as banner** | Shows the announcement at the top of the pages |
| **Require acknowledgement** | Asks everyone to confirm |
| **Track opens** | Records who opened the announcement |
| **Send email notification** | Adds an e-mail; needs e-mail sending |

<img src="../images/en/17-announcements-status-diagnostics/02-new-announcement.webp" alt="Form for a new announcement: title, body, type, severity, dates and the display, tracking and e-mail options" width="760">

Afterwards, **Edit** corrects it, **Tracking** shows who opened, read or acknowledged it, and **Delete** removes it.

## System state

The **System state** page (**System Status** in the menu), reserved for the **Super admin**, gives the health at a glance: application, database, disk space of the server, information about the instance and checks of the directories.

<img src="../images/en/17-announcements-status-diagnostics/03-system-state.webp" alt="System state page: health of the application, database and disk, instance information and directory checks" width="853">

The disk shown is that of the Link2NAS server, not of your NAS.

In **Admin**, **Diagnostics** gives a summary of the same kind, and **Events** the alerts of the system. To go further, read the logs of the server and [chapter 19](19-troubleshooting-faq-limits.md).

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/17-annonces-etat-diagnostic.md)

← Previous: [16. SSO, identity proxy, email and notifications](16-sso-email-notifications.md) · Next: [18. Single-user and multi-user modes](18-single-multi-user.md) →
<!-- nav:end -->
