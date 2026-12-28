<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/10-cles-api.md)

← Previous: [9. Notifications](09-notifications.md) · Next: [11. qBittorrent integration](11-qbittorrent-integration.md) →
<!-- nav:end -->

# 10. API keys

*Link2NAS user guide — covers version v3.7.0-beta.11*

An API key lets another application act for you without knowing your password. In beta.11 it has a single use: “qBittorrent / Prowlarr”, that is, the compatible interface described in [chapter 11](11-qbittorrent-integration.md).

## Create a key

1. Open **Settings**, **API Keys** section.
2. Click **Create key**.
3. Give a **Name** that says where the key will be used, and tick the scope.
4. Confirm.

The full key is shown only once. Copy it straight into the application that will use it: after you close the notice, it is not shown again.

<img src="../images/en/10-api-keys/02-new-key.webp" alt="Notice “API key created — copy it now” with the full key, replaced here by an example, and the Copy button" width="760">

## Follow and withdraw keys

The list shows the beginning of each key, its scope, its creation date and its last use.

<img src="../images/en/10-api-keys/01-keys.webp" alt="API Keys section: two keys with their beginning, scope, dates and the Revoke button" width="760">

- **Revoke** disables the key at once: the application that uses it is refused.
- A revoked key can then be deleted for good.
- A lost key cannot be shown again: revoke it and create another one.

## What these keys do not do

They do not give access to the main API of Link2NAS, which requires a sign-in session (see the [API documentation](../../API.md)).

Treat a key as a password: anyone who holds it can start downloads with your account.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/10-cles-api.md)

← Previous: [9. Notifications](09-notifications.md) · Next: [11. qBittorrent integration](11-qbittorrent-integration.md) →
<!-- nav:end -->
