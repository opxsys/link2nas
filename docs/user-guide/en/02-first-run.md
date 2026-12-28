<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/02-premier-demarrage.md)

← Previous: [1. Overview](01-overview.md) · Next: [3. Interface, themes and accessibility](03-interface-themes-accessibility.md) →
<!-- nav:end -->

# 2. First run

*Link2NAS user guide — covers version v3.7.0-beta.11*

This chapter takes you from a new installation to a first link ready to download. You will create the administrator account, declare a provider and send a link. You can then add a destination if you wish.

## Before you start

You need:

- a Link2NAS instance, installed and running: see the [installation](../../INSTALL.md) and [Docker](../../DOCKER.md) guides. With Docker Compose, all services start together, including the scheduler (`scheduler`) that follows the progress of jobs;
- the address of that instance, for example `https://link2nas.example.test`;
- a Real-Debrid or AllDebrid account, and its API key, available in your account area at that provider;
- optional: a Synology NAS, if you want the files to be sent to it.

> Warning: as long as no account exists, the first person who opens the page can create the administrator account. Create it at the very first start, before you make the instance reachable from outside.

## Create the administrator account

Open the address of your instance. As long as no account exists, the **Initial Setup** page is shown.

<img src="../images/en/02-first-run/01-admin-account.webp" alt="Completed Initial Setup form: display name, email address, password typed twice, English language and the Create administrator button" width="408">

1. Fill in **Display name (optional)**, **Email** and **Password**, then type the password again in **Confirm password**.
2. Choose the **Language** of the interface.
3. Click **Create administrator**.

The password must be at least 10 characters long (default setting). You are signed in at once and arrive on the **Home** page. This first account is the super administrator: it has every right on the instance.

## Add a provider

The provider is the service that downloads for you. As long as no provider is active, the home page lists the remaining steps under **Before your first job**.

<img src="../images/en/02-first-run/02-before-first-job.webp" alt="Before your first job list: account created, then the provider to add and the optional destination, each with a Set up button" width="760">

1. Next to **Add or enable a provider**, click **Set up**. The **Settings** page opens on the **Providers** section.
2. Click **Add provider**.
3. Fill in the window:
   - **Name**: a name that lets you recognise it, for example “My Real-Debrid”;
   - **Provider type**: Real-Debrid or AllDebrid;
   - **API key**: the key copied from your account area at the provider;
   - leave **Enabled** ticked and tick **Default**.
4. Click **Add provider**.

<img src="../images/en/02-first-run/03-add-provider.webp" alt="Add provider window: name My Real-Debrid, type Real-Debrid, hidden API key, Enabled and Default boxes ticked" width="448">

The key is stored encrypted and is not shown again.

> Note: the key is not checked when you save it. If it is wrong, the first job tells you (see [If something goes wrong](#if-something-goes-wrong)).

## Send your first link

Go back to the **Home** page. The **Paste one or more magnet links or URLs** area is the way into Link2NAS.

1. Paste a magnet link or a URL. To send several, put one per line.
2. Read the line below the area: it says what you will get and through which provider. Without a destination, you get download links.
3. Click **Send**.

<img src="../images/en/02-first-run/04-first-link.webp" alt="Drop area containing a magnet link, with the Send button and the line saying download links will be produced via My Real-Debrid" width="760">

Link2NAS creates the job, starts it and shows the result.

<img src="../images/en/02-first-run/05-submission-result.webp" alt="Submission result: one job created and started, with the View job link" width="760">

Click **View job**, or open the **Jobs** page from the menu. The status changes by itself: there is no need to reload the page. How long it takes depends on the provider and the file.

When the status becomes **Ready**, open the **Links** tab: your download links are there.

<img src="../images/en/02-first-run/06-job-links.webp" alt="Details of a Ready job: the Source, Debrid and Destination steps are done, with the Copy link, Regenerate, Cancel and Delete buttons and the Links tab open" width="360">

- **Copy link** copies the download link.
- **Regenerate** asks the provider for a new link.

> Note: just after sending, the status may read “Started” for a few seconds.

## Add a destination (optional)

Without a destination, Link2NAS gives you links: this is the **Links only** mode. With a destination, it sends the files there: either to a Synology NAS, or to the local storage of the server that runs Link2NAS.

### Allow local storage

Local storage requires the **Local space** permission, which the first administrator does not have automatically. Without it, only the Synology NAS is offered, with this message:

<img src="../images/en/02-first-run/07-local-space-missing.webp" alt="Destination type field limited to Synology NAS, followed by a message saying that the local space is not granted to the account" width="430">

To grant yourself the permission:

1. Open the **Admin** page, then the **Users** section.
2. Next to your account, click **Edit**.
3. Tick **Local space**, then click **Save changes**.

<img src="../images/en/02-first-run/08-grant-local-space.webp" alt="Super admin, Active, Email verified and Local space boxes, the last one ticked, above the Save changes button" width="760">

### Create the destination

1. Open the **Settings** page, **Destinations** section, and click **Add destination**.
2. Enter a **Name**, choose “Local” in **Destination type**, then give a **Base path (relative)**, for example `downloads`.
3. Tick **Default** so that new jobs are sent there.
4. Click **Add destination**.

<img src="../images/en/02-first-run/09-local-destination.webp" alt="Add destination window: name Server storage, type Local, base path downloads, Enabled and Default boxes ticked" width="448">

For a Synology NAS, choose that type, then fill in **Synology URL**, **Username** and **Password**.

## In single-user mode

An instance can be configured for one person only, with the `LINK2NAS_SINGLE_USER_MODE=true` variable (see the [configuration](../../CONFIGURATION.md) guide). The first run then differs in three ways:

- there is no account to create and no sign-in: Link2NAS opens straight on the home page, and you start by adding a provider;
- anyone who reaches the address has every right: protect the access, for example by limiting it to your local network or by putting the instance behind a proxy that asks for authentication;
- the local storage permission cannot be granted, because the users section does not exist in this mode. Only the Synology NAS is then offered.

## If something goes wrong

| What you see | What to do |
|---|---|
| The **Initial Setup** page does not appear | An account already exists: use **Sign in**. |
| “The password must contain at least 10 characters.” | Choose a longer password. |
| A **Failed** job, with “The provider refuses the access key.” | Correct the key in **Settings**, **Providers** section, then click **Restart** in the job details. |
| The job status never changes | Check that the `scheduler` service is running (`docker compose ps`). Meanwhile, the **Refresh** button of the job asks the provider. |

---

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/02-premier-demarrage.md)

← Previous: [1. Overview](01-overview.md) · Next: [3. Interface, themes and accessibility](03-interface-themes-accessibility.md) →
<!-- nav:end -->
