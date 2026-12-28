<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/18-mono-multi-utilisateur.md)

← Previous: [17. Announcements, system status and diagnostics](17-announcements-status-diagnostics.md) · Next: [19. Troubleshooting, FAQ and known limitations](19-troubleshooting-faq-limits.md) →
<!-- nav:end -->

# 18. Single-user and multi-user modes

*Link2NAS user guide — covers version v3.7.0-beta.11*

The mode is chosen at installation, with the `LINK2NAS_SINGLE_USER_MODE` variable (see the [configuration documentation](../../CONFIGURATION.md#single-user-mode)). By default, the instance is multi-user.

> ⚠️ Warning: single-user mode asks for no sign-in. Anyone who can open the address of the instance has every right. Keep it for a trusted network, or put an access protection in front of Link2NAS (VPN, proxy with authentication).

## What changes

| | Multi-user | Single-user |
|---|---|---|
| Sign-in | Required | None |
| First run | Creation of the administrator account | Account created automatically |
| Accounts and roles | As many as needed | Only one, **Super admin** |
| **Users** and **Announcements** | Available | Absent |
| **SSO / OIDC** and **Identity Proxy** | Available | Absent |
| Password change | Available | Disabled |
| Server storage | According to the right of each account | Cannot be allowed |

Providers, destinations, jobs, Prowlarr, qBittorrent, notifications and API keys work the same way.

<img src="../images/en/18-single-multi-user/01-admin.webp" alt="Admin in single-user mode: the menu has no Users, Announcements, SSO or identity proxy" width="853">

## Which one to choose?

- Single-user: you are alone, on a network that you control.
- Multi-user: several people, or an instance reachable from outside.

## Change the mode

Do not change the mode of an instance already in use: no migration is provided. Going back to multi-user, the automatically created account has no password and cannot administer the instance. To change cleanly, start from an empty database.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/18-mono-multi-utilisateur.md)

← Previous: [17. Announcements, system status and diagnostics](17-announcements-status-diagnostics.md) · Next: [19. Troubleshooting, FAQ and known limitations](19-troubleshooting-faq-limits.md) →
<!-- nav:end -->
