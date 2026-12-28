<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/08-recherche-prowlarr.md)

← Previous: [7. Tracking jobs](07-tracking-jobs.md) · Next: [9. Notifications](09-notifications.md) →
<!-- nav:end -->

# 8. Prowlarr search

*Link2NAS user guide — covers version v3.7.0-beta.11*

[Prowlarr](https://prowlarr.com) is a separate application that queries your indexers. If you have one, Link2NAS can search with it and start a result in one click. Installing Prowlarr and its indexers is not covered here.

The **Prowlarr** entry appears in the menu when a configuration is available: yours, or the one provided by the administrator.

## Set up your Prowlarr

1. Open **Settings**, **Prowlarr** section, **Native Search** tab.
2. Tick **Enable personal Prowlarr integration**.
3. Fill in **Base URL**, the address of Prowlarr as seen from the Link2NAS server, and **API key**, copied from the settings of Prowlarr.
4. Click **Save changes**, then **Test connection**.

<img src="../images/en/08-prowlarr-search/01-settings.webp" alt="Prowlarr settings: box to enable the personal integration, base URL, masked API key and the Save changes and Test connection buttons" width="760">

Your configuration takes priority over the global one. If the administrator provided one, you have nothing to do.

## Search

1. Open the **Prowlarr** page.
2. Type a search in **Search query**, or choose a recent period.
3. If needed, narrow the **Period**, **Categories** and **Indexers**.
4. Click **Search**.

Without a term, a search is possible only over a period of 30 days at most.

<img src="../images/en/08-prowlarr-search/02-results.webp" alt="Prowlarr page: search form and results with title, size, seeders, age, indexer and the Add &amp; start button" width="853">

## Start a result

**Add & start** creates a job with your default provider and your default destination, or in links only mode if you have none. The job then appears in **Jobs**.

## Saved searches

**Save search** keeps the term and the filters under the name you choose, listed under **Saved searches**. They are stored in this browser only: they do not follow you to another device and disappear if you clear the data of the site.

## If something goes wrong

| Message | What to do |
|---|---|
| **Prowlarr does not answer.** | Check that Prowlarr is running, then its address and key in the settings. |
| **Prowlarr refuses the API key.** | Copy the key from Prowlarr again. |
| **No results for this search.** | Widen the period or the categories. |

On an installation set with `WEB_CONCURRENCY` above 1, adding a result can be refused as expired: search again, or see with the administrator.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/08-recherche-prowlarr.md)

← Previous: [7. Tracking jobs](07-tracking-jobs.md) · Next: [9. Notifications](09-notifications.md) →
<!-- nav:end -->
