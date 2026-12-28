<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/04-fournisseurs-destinations.md)

← Previous: [3. Interface, themes and accessibility](03-interface-themes-accessibility.md) · Next: [5. Home and creating jobs](05-creating-jobs.md) →
<!-- nav:end -->

# 4. Providers and destinations

*Link2NAS user guide — covers version v3.7.0-beta.11*

The provider downloads for you. The destination receives the files. Each user sets up their own in **Settings**; they are not shared with other accounts.

## Providers

Link2NAS supports Real-Debrid and AllDebrid. You need an account with the service you choose, and its API key.

<img src="../images/en/04-providers-destinations/01-providers.webp" alt="Providers section: two profiles with their Active, Default and API key set badges, and the Edit, Test, Disable and Delete buttons" width="760">

### Add or edit

Adding one is described in [chapter 2](02-first-run.md). You can create several profiles, for example one per service.

The **Edit** button opens the profile. The type can no longer be changed; leave the key field empty to keep the current key, then click **Save changes**.

<img src="../images/en/04-providers-destinations/02-edit-provider.webp" alt="Window to edit a provider: name, type that cannot be changed, API key to leave empty to keep it, Enabled and Default boxes" width="448">

The key is stored encrypted. It is not checked when you save it: use **Test**.

### Test

The test asks the provider. A success shows **Connected**, followed by the name of your account. When the provider reports the end of your subscription, the profile then shows it:

| Shown | Meaning |
|---|---|
| **Expires** and a date | End of the subscription |
| **Expires soon** | 7 days or less are left |
| **Expired** | The date has passed |

### Default, disable, delete

- The **Default** provider is used for new submissions. **Set as default** replaces it.
- **Disable** keeps the profile without using it. To disable the default provider, make another one the default first, if there is one.
- **Delete** is final. Existing jobs that used the provider are not deleted.

Without an active provider, no job can be started.

## Destinations

A destination is optional. Without a default destination, new jobs are “Links only” (see [chapter 6](06-links-only-mode.md)).

<img src="../images/en/04-providers-destinations/03-destinations.webp" alt="Destinations section: a Synology NAS and the server storage, with their Edit, Test and Delete buttons" width="760">

### Synology NAS

Link2NAS hands the links to Download Station on the NAS, which downloads the files itself. The account you give must have access to Download Station and File Station, and the NAS must be able to reach the provider.

Click **Add destination**, choose the Synology type, then fill in:

| Field | Content |
|---|---|
| **Name** | The name shown in Link2NAS |
| **Synology URL** | The address of your NAS, reachable from the Link2NAS server |
| **Username** and **Password** | An account of the NAS |
| **Destination folder (optional)** | The path where the files are put, for example `downloads` or `video/movies`. It starts with a shared folder that already exists; the subfolders of the files are created |
| **Verify SSL certificate** | Keep it ticked, unless you use a self-signed certificate that you know |
| **Enabled** and **Default** | Use the profile; send new jobs to it |

<img src="../images/en/04-providers-destinations/04-add-synology.webp" alt="Add destination window for a Synology type: name, URL, username, password, destination folder and SSL certificate check" width="448">

Prefer an account of the NAS dedicated to Link2NAS, limited to the download folder.

### Server storage

The local destination stores the files on the server, in your personal space. Fill in **Base path (relative)**, for example `downloads`.

This type is offered only if your account is allowed to use the local space. A Super Admin grants it in **Admin**, **Users**; the first administrator does not have it either at the start (see [chapter 2](02-first-run.md)).

### Test, edit, delete

- **Test** checks the access. For the server storage, the test creates the folder and writes a temporary file in it.
- The default destination receives new submissions; you can choose another one for each submission.
- **Delete** removes the profile, not the files already transferred.

## If something goes wrong

| What you see | What to do |
|---|---|
| **Test failed** on a provider | Check the API key and the subscription. Open **Technical detail** to read the answer received. |
| Failed test on a NAS | Check the address, the account, the certificate, and that the Link2NAS server can reach the NAS. |
| The local type is not offered | Your account is not allowed to use the local space. |

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/04-fournisseurs-destinations.md)

← Previous: [3. Interface, themes and accessibility](03-interface-themes-accessibility.md) · Next: [5. Home and creating jobs](05-creating-jobs.md) →
<!-- nav:end -->
