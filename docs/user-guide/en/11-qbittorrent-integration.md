<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/11-integration-qbittorrent.md)

← Previous: [10. API keys](10-api-keys.md) · Next: [12. Signing in](12-signing-in.md) →
<!-- nav:end -->

# 11. qBittorrent integration: send from Prowlarr

*Link2NAS user guide — covers version v3.7.0-beta.11*

Link2NAS imitates part of the interface of qBittorrent, so Prowlarr can send downloads to it as to a torrent client. The provider downloads: Link2NAS is not a BitTorrent client.

Prowlarr is the tool that was tried. Sonarr, Radarr and others may work, without guarantee.

## Before you start

- An active default provider (see [chapter 4](04-providers-destinations.md)).
- An API key with the “qBittorrent / Prowlarr” scope (see [chapter 10](10-api-keys.md)).

## Settings in Prowlarr

In Prowlarr, open “Settings”, “Download Clients”, add a “qBittorrent” client and fill in:

| Field of Prowlarr | Value |
|---|---|
| Name | `Link2NAS`, or what you like |
| Host | The name or address of your Link2NAS server |
| Port | The port through which you open Link2NAS |
| URL Base | `/qbittorrent` |
| Username | Any value: it is not checked |
| Password | Your API key |
| Category | Optional |
| Use SSL | Ticked if Link2NAS is served over HTTPS |

If the “URL Base” field is not shown, display the advanced options. Click “Test”, then save.

The guide displayed in Link2NAS (**Settings**, **Prowlarr**, **Submit from Prowlarr**) says `/api/qbt` for this field. That value is wrong: use `/qbittorrent`.

## What happens on sending

- A job is created with your default provider and your default destination, or in links only mode if you have none.
- It starts at once, even if Prowlarr asks for a pause.
- The category is recorded but changes nothing.
- Link2NAS does not send back to Prowlarr the list or the progress of downloads: follow them in **Jobs**.

The details of the compatibility are described in [qBittorrent compatibility](../../QBITTORRENT_COMPATIBILITY.md) and in the [Prowlarr guide](../../PROWLARR.md).

## If something goes wrong

| What you see in Prowlarr | What to do |
|---|---|
| The test fails to connect | Check the host, the port and “URL Base” |
| The test fails to authenticate | The key is wrong or revoked |
| The sending is refused | Check that a default provider is active |

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/11-integration-qbittorrent.md)

← Previous: [10. API keys](10-api-keys.md) · Next: [12. Signing in](12-signing-in.md) →
<!-- nav:end -->
