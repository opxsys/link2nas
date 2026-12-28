<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/12-connexion.md)

← Previous: [11. qBittorrent integration](11-qbittorrent-integration.md) · Next: [13. My account and my space](13-account-and-space.md) →
<!-- nav:end -->

# 12. Signing in

*Link2NAS user guide — covers version v3.7.0-beta.11*

The sign-in page shows only the methods enabled on your instance. In single-user mode there is none: the application opens directly (see [chapter 18](18-single-multi-user.md)).

<img src="../images/en/12-signing-in/01-login.webp" alt="Sign-in page: e-mail address, password, Sign in, forgotten password, login link by e-mail and OIDC sign-in button" width="408">

## With your password

Enter your address in **Email**, your **Password**, then click **Sign in**.

By default the password must have at least 10 characters. The administrator can require more; the rules are shown when a password is refused.

## Forgotten password

1. Click **Forgot password?**
2. Enter your address and click **Send reset link**.
3. Open the link you receive and choose a new password. The link is valid for 2 hours by default, and only once.

These two e-mail links are offered only if e-mail sending is set up. The answer is the same whether the address is known or not.

## Login link by e-mail

**Receive a login link by email**, then **Send login link**: the link you receive signs you in without a password. It is valid for 15 minutes by default.

It is sent only to an active, unexpired account whose address is verified. If nothing arrives, verify your address from **Settings**, **Account** (see [chapter 13](13-account-and-space.md)) or ask an administrator.

## Invitation

A new account usually receives an invitation link. Open it, choose your password and click **Activate account**. The link is valid for 48 hours by default.

If the administrator gave you a temporary password, you must change it at your next sign-in.

## Sign-in through an identity provider (OIDC)

If the administrator has set up a single sign-on service, a dedicated button appears. Your account is found by your e-mail address, which that service must have verified. Depending on the setting, an account can be created at the first sign-in.

## Cloudflare Access

On an instance behind Cloudflare Access, you can be signed in with the identity that Cloudflare has already checked, through a button or automatically. **Sign in manually** then lets you use another method.

## Length of a session

A session without activity expires, after 30 minutes by default; the administrator sets this delay. Sign out from your account window, especially on a shared device.

## If something goes wrong

| What happens | Likely cause |
|---|---|
| Sign-in is refused with the right password | Disabled or expired account |
| Requests are refused after several attempts | The limit of attempts is reached: wait |
| A link is “invalid, expired, or already used” | Ask for a new one |

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/12-connexion.md)

← Previous: [11. qBittorrent integration](11-qbittorrent-integration.md) · Next: [13. My account and my space](13-account-and-space.md) →
<!-- nav:end -->
