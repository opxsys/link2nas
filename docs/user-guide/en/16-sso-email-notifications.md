<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/16-sso-email-notifications.md)

← Previous: [15. Instance settings](15-instance-settings.md) · Next: [17. Announcements, system status and diagnostics](17-announcements-status-diagnostics.md) →
<!-- nav:end -->

# 16. SSO, identity proxy, e-mails and notifications

*Link2NAS user guide — covers version v3.7.0-beta.11*

These settings are reserved for the **Super admin**, in **Admin**. Single sign-on and the identity proxy do not exist in single-user mode.

## SSO / OIDC

Your users sign in with an account of an OpenID Connect service, for example Keycloak.

1. In **SSO / OIDC**, click **Add OIDC provider**.
2. Fill in the **Name**, the **Slug** (a short identifier), the **Issuer URL**, the **Client ID** and the **Client secret** given by the service.
3. Declare at that service the return address shown under **Redirect URI / Callback URL**.
4. If needed, set the **Button label**, the allowed domains and the automatic creation of accounts.
5. Leave **Enabled** ticked, click **Save provider**, then **Test discovery**.

<img src="../images/en/16-sso-email-notifications/01-oidc.webp" alt="Form of an OIDC provider: name, slug, issuer URL, client identifiers, return address, button label and allowed domains" width="536">

- The service must declare the e-mail address as verified.
- An existing account is linked by that address at the first sign-in.
- **Auto-create users on first login** creates unknown accounts, with the User role. The allowed domains limit that creation.

## Identity proxy

Only Cloudflare Access is supported: Cloudflare protects the application and passes a signed identity to Link2NAS.

Enter the **Team domain** and the **Audience (AUD)** of your Cloudflare application, tick **Enabled**, then test the connection. The “Auto-login” box skips the sign-in page. Here, the allowed domains limit every sign-in.

The identity proxy and an OIDC provider cannot be active at the same time.

## E-mails

The **SMTP** tab enables sending: **Host**, **Port**, credentials, **From email** and **From name**, with **Use STARTTLS** or **Use SSL/TLS**, never both. **Send test email** checks the configuration.

<img src="../images/en/16-sso-email-notifications/02-smtp.webp" alt="SMTP configuration: activation, host, port, credentials, sender, encryption, saving and test e-mail" width="760">

As long as sending is not set up, there is no forgotten password, no login link and no e-mail notifications. Invitation links are copied by hand.

### E-mail templates

The **Email Templates** tab lets you change each message, in each language: **Subject** and **Body**, with the variables offered. **Preview** shows the result, **Reset to default** cancels your changes.

<img src="../images/en/16-sso-email-notifications/03-template.webp" alt="Invitation e-mail template: choice of template and language, available variables, subject, body and preview and reset buttons" width="760">

## Notification delivery

**Maximum event age** (24 hours at the start): beyond it, a waiting notification is no longer sent. The sending itself is done by the **Notification Dispatcher** (see [chapter 15](15-instance-settings.md)). Each user chooses their channels and rules ([chapter 9](09-notifications.md)).

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/16-sso-email-notifications.md)

← Previous: [15. Instance settings](15-instance-settings.md) · Next: [17. Announcements, system status and diagnostics](17-announcements-status-diagnostics.md) →
<!-- nav:end -->
