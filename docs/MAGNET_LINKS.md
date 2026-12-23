# Magnet links (`magnet:` protocol handler)

Link2NAS can register itself in the browser as the handler for `magnet:` links, without any extension.
Enable it in **Settings > Magnet links**. A click on a magnet link then creates and starts a job with
your default provider and default destination, then opens the jobs page on that job.

## Requirements

- HTTPS, or access through `localhost`. Plain `http://` on an IP address or host name does not work.
- A default (or single enabled) provider and destination.
- A local default destination requires the local space permission on the account.

## Behaviour

- The handler URL is `/magnet#k=<key>&u=<link>`. The fragment is never sent to the server, so neither
  the key nor the link appears in HTTP access logs. It is removed from the address bar on load.
- The link is kept in `sessionStorage` for 10 minutes so that it survives sign-in.
- A job that already exists for the same link and provider is selected and **not** restarted,
  including a failed or cancelled one.
- If the server response is lost, the link is not sent again. Please check the jobs page.
- A confirmation is requested instead of automatic creation when the key does not match, the account
  did not activate the feature on this browser, or the signed-in account changed since the link arrived.

## After a link is added

Settings > Magnet links offers two choices, stored per browser and per account:

- **Stay on Link2NAS** (default): the jobs page opens on the new job.
- **Return to the previous page**: after a successful automatic submission, the browser goes back.

Link2NAS stays open when the job could not be started, when an existing failed or cancelled job was
found, after a manual confirmation, after a sign-in or password step, and when the tab has no previous
page (for example a link opened in a new tab). Returning reloads or restores the previous page:
unsaved input there may be lost. A Cloudflare Access sign-in happens before Link2NAS loads and can
only be detected from the referrer; if in doubt, keep the default.

## Other open Link2NAS tabs

Tabs of the same instance are informed through `BroadcastChannel`. Only the job and user identifiers
are sent. The dashboard and jobs pages refresh; the jobs page also selects the job, unless a field is
focused, a dialog or choice is open, or a status filter is active. No tab is brought to the front.

## Security considerations

Once the handler is registered, **any website able to open a `magnet:` link can start a download**
without confirmation. This follows from the one-click design. The key only blocks hand-crafted
`/magnet` URLs; it cannot tell a deliberate click from a page redirecting to `magnet:`.
Remove the association if this is not acceptable.

The key and activation list are stored in `localStorage` on the browser. They are not an
authentication secret: every request still requires a valid session.

## Known limitations

| Case | Effect |
|---|---|
| Safari, iOS and most mobile browsers | The association is not available. |
| Firefox | A page cannot remove the association. Remove it in Firefox settings (Applications). |
| All browsers | The page cannot read whether the association was accepted or is still active. |
| Email sign-in link (magic link) opening a new tab | The pending link is lost. Click the magnet link again. |
| Expired Cloudflare Access session | Access intercepts the request before Link2NAS loads. The fragment survives only if the browser carries it through the redirects, and it may then be readable by the identity provider page. If the link is lost, sign in and click it again. |
| Several browsers or profiles | Activation is per browser profile and per account. |

## Manual checks before a release

The native handler cannot be exercised by the automated tests. On Chrome or Edge and on Firefox,
over HTTPS:

1. Associate, accept the browser request, then click a magnet link from another site.
2. Check the job is created once, selected, and that the link name is intact.
3. Repeat while signed out, and behind Cloudflare Access with an expired session if used.
4. Dissociate and check the link no longer creates a job automatically.
5. Choose "Return to the previous page", click a link from another site and check you are returned
   there once, with one job. Repeat with a second Link2NAS tab open on the jobs page.
