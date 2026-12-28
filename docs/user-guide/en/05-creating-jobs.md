<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/05-creer-des-jobs.md)

← Previous: [4. Providers and destinations](04-providers-destinations.md) · Next: [6. Links-only mode](06-links-only-mode.md) →
<!-- nav:end -->

# 5. Creating jobs

*Link2NAS user guide — covers version v3.7.0-beta.11*

A job is a download request. This chapter shows the ways to create one. You need at least one active provider (see [chapter 4](04-providers-destinations.md)).

## What you can send

| Source | Form |
|---|---|
| Magnet link | An address that starts with `magnet:?` |
| Direct link | An `http://` or `https://` address of a file, on a host that your provider supports |
| Torrent file | A `.torrent` file from your device |

A web address that ends with `.torrent` is treated as a direct link: the provider receives the address, not the content of the torrent. Download the file to your device instead, then send it.

## From the home page

1. Paste one or more links in the field, one per line. Identical lines count once.
2. Read the line under the field: **To** a destination, **via** a provider.
3. To change either of them for this submission, click **Change**.
4. Click **Send**.

<img src="../images/en/05-creating-jobs/01-drop.webp" alt="Home page: two links pasted in the field, the Provider and Destination lists open and the Send button" width="760">

## The outcome of a submission

Under the field, each line you sent gets its outcome.

<img src="../images/en/05-creating-jobs/02-outcome.webp" alt="Outcome of a submission: one link created and started, another one already there and not started again" width="760">

| Outcome | Meaning | What to do |
|---|---|---|
| **Created and started** | The provider is working | Follow the job |
| **Created, but not started** | The job exists, the start failed | Fix the cause shown, then start the job from **Jobs** |
| **Created, but failed** | The provider refused the content | Open the job to read the error |
| **Already there, not started again** | The same source already exists at this provider | Nothing: no duplicate is created |
| **Already there, failed or cancelled: not started again** | The same source exists, but it has stopped | Restart that job from **Jobs** |

Do not send a link again to retry: act on the existing job.

## .torrent files

1. On the home page, click **Send .torrent files**. The **New Job** page opens on the **Torrent Files** tab.
2. Click in the area, or drag one or more `.torrent` files onto it. Each file becomes a job.
3. Check the provider and the destination, then click **Create Job**. With several files, the button shows their number.

<img src="../images/en/05-creating-jobs/03-torrent.webp" alt="Torrent Files tab: the drop area, two chosen .torrent files and the create button" width="760">

The **New Job** page also opens from **Jobs**. Its **Magnet / Links** tab accepts the same links as the home page.

## Open magnet links with Link2NAS

Your browser can give Link2NAS the magnet links you click. In **Settings**, **Magnet links** section, click **Associate magnet links**, then accept the request of the browser.

<img src="../images/en/05-creating-jobs/04-magnet-links.webp" alt="Magnet links section: button to associate magnet links and the choice of what happens after a link is added" width="760">

- This needs an HTTPS address (or `localhost`). Desktop Chrome, Edge and Firefox support it; Safari, iOS and most mobile browsers do not.
- One click creates and starts the job with your default provider and destination, without confirmation. Any website able to open a magnet link can therefore start a download without asking you.
- Under **After a link is added**, choose to stay on Link2NAS or to return to the previous page.
- **Remove association** cancels it.
- If you are no longer signed in when you click, the link can be lost in some cases (sign-in by magic link, expired Cloudflare Access session): click it again once signed in.

## Other ways

- From the Prowlarr search: [chapter 8](08-prowlarr-search.md).
- From Prowlarr or another tool, as with qBittorrent: [chapter 11](11-qbittorrent-integration.md).

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/05-creer-des-jobs.md)

← Previous: [4. Providers and destinations](04-providers-destinations.md) · Next: [6. Links-only mode](06-links-only-mode.md) →
<!-- nav:end -->
