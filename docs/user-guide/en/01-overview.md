<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/01-presentation.md)

Next: [2. First run](02-first-run.md) →
<!-- nav:end -->

# 1. Overview

*Link2NAS user guide — covers version v3.7.0-beta.11*

Link2NAS is a web application that you host yourself. You give it a magnet link, a `.torrent` file or a direct link; it asks a debrid service (Real-Debrid or AllDebrid) to download for you, then gives you download links or sends the files to your NAS or to the storage of the server.

<img src="../images/en/01-overview/01-home.webp" alt="Home page: announcement banner, field to paste links, four counters, list of recent jobs and side menu with Home, Jobs, Settings and Menu" width="820">

## Words to know

| Term | Meaning |
|---|---|
| Job | A download request and its follow-up, from the link you send to the result |
| Provider | The service that downloads for you: Real-Debrid or AllDebrid |
| Destination | Where Link2NAS puts the files: a Synology NAS or the storage of the server |
| Links only | No destination: you get links and download yourself |
| Instance | Your installation of Link2NAS |

## What Link2NAS is not

- It is not a BitTorrent client: the provider downloads the torrents.
- It is not a replacement for qBittorrent: the compatible interface only receives submissions from other tools (see chapter 11).

## Roles

- The **Super Admin** has every right, and is the only one who sees the **Admin** and **System Status** pages.
- A **User** manages their own jobs, providers, destinations and account.

An instance can also be set up for a single person, without sign-in: this is single-user mode (see chapter 18).

## The pages

| Page | What it is for | Chapter |
|---|---|---|
| **Home** | Send links, see the counters and the latest jobs | 5 |
| **Jobs** | Follow jobs and act on them | 7 |
| **Settings** | Providers, destinations, account, appearance, API keys, notifications, Prowlarr, magnet links, personal space | 4, 9, 10, 13 |
| **Prowlarr** | Search your indexers, when Prowlarr is set up | 8 |
| **Announcements** | Read the messages of the administrators | 17 |
| **My Notifications** | See your rules and the notifications sent | 9 |
| **Admin** | Set up the instance | 14 to 17 |
| **System Status** | Check the health of the instance | 17 |

## Where to start

- You are new to Link2NAS: chapters 2, 5 and 7.
- You want to automate: chapters 8 to 11.
- You administer the instance: chapters 14 to 18.
- Something does not work: chapter 19.

## Technical documents

Installation and environment variables are described in the [installation](../../INSTALL.md), [Docker](../../DOCKER.md) and [configuration](../../CONFIGURATION.md) guides. The changes of each version are in the [release notes](../../RELEASE_NOTES.md), and known defects in the [known issues](../../KNOWN_ISSUES.md).

Link2NAS v3.7.0-beta.11 is a beta version.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/01-presentation.md)

Next: [2. First run](02-first-run.md) →
<!-- nav:end -->
