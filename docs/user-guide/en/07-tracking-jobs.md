<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/07-suivre-les-jobs.md)

← Previous: [6. Links-only mode](06-links-only-mode.md) · Next: [8. Prowlarr search](08-prowlarr-search.md) →
<!-- nav:end -->

# 7. Following jobs: statuses, errors and actions

*Link2NAS user guide — covers version v3.7.0-beta.11*

The **Jobs** page gathers all your downloads. It updates by itself: every 5 seconds while a job is progressing, every 30 seconds otherwise, and not at all when the tab is hidden.

<img src="../images/en/07-tracking-jobs/01-list.webp" alt="Jobs page: search, filters by status, provider and destination, list of jobs with status, size, destination and date, and details of the chosen job on the right" width="853">

## Find a job

- The search by name, in the field above the list.
- **Filters** by status, provider and destination, with the number of jobs for each value.
- The sort, by creation or update date, name, size or status.
- **Per page**: 25, 50, 100 or 200 jobs. Your choice is remembered in this browser.

The filters and the page are written in the address, so you can bookmark it.

## Statuses

| Status | Meaning |
|---|---|
| **Created** | The job exists but has not been started |
| **Downloading** | The provider is downloading; the percentage is the provider's |
| **Waiting files selection** | The provider waits for a choice of files; Link2NAS usually selects all of them by itself |
| **Downloaded** | The provider has finished, the links are not prepared yet; this state is normally very brief |
| **Ready** | The download links are available |
| **Completed** | The files have been handed to the destination |
| **Failed** | The job stopped on an error |
| **Cancelled** | You cancelled the job |

For a job with a destination, the list adds the state of the transfer: **Sending** and a percentage, or **Sending failed**.

With a Synology NAS, **Completed** means that the tasks have been created in Download Station. The NAS may still be downloading: follow it on the NAS.

## The details of a job

Click a job. On a computer the details are shown on the right; on a narrow screen they cover the list.

<img src="../images/en/07-tracking-jobs/02-detail.webp" alt="Details of a downloading job: name, status, Source, Debrid and Destination cycle, progress, available actions and tabs" width="400">

At the top, the cycle shows the steps: the source, the debrid service (the provider) and the destination, each one done, in progress, not yet, failed or cancelled. The tabs give:

| Tab | Content |
|---|---|
| **Summary** | The essentials: provider, destination, dates, error if any |
| **Destination** | The state of the transfer and its message |
| **Files** | The list of files |
| **Links** | The download links |
| **Technical** | Identifiers and values useful for a diagnosis |

## Actions

Only the actions that the job allows are offered.

| Action | Effect | Available when the job is… |
|---|---|---|
| **Start** | Hands it to the provider | created |
| **Refresh** | Asks the provider for the state | in progress at the provider |
| **Select all files** | Confirms the selection at the provider | waiting for a selection |
| **Generate link** | Prepares the download link | downloaded |
| **Copy link** or **Copy all** | Copies the links | ready |
| **Regenerate** | Asks for a new link | ready or completed, with a single file (otherwise file by file in **Links**) |
| **Send** | Transfers to a destination | ready, and not sent yet |
| **Resend** | Starts the transfer again | completed |
| **Other dest** | Transfers somewhere else | ready or completed, with another destination available |
| **Clone** | Runs the same source again at another provider | if you have another active provider |
| **Stop download** | Interrupts the transfer to the server storage | being transferred |
| **Cancel** | Stops the job at the provider | not finished yet |
| **Restart** | Runs the job again | failed or cancelled |
| **Delete** | Removes the job | in every case |

### Cancel or delete?

- **Cancel** removes the job at the provider and keeps it in the list with the **Cancelled** status. Its links are no longer available. It can be restarted after a short delay set by the administrator.
- **Delete** removes the job from Link2NAS, after a confirmation. The window says so: “This is permanent. Downloaded files are not affected.”

## Understanding an error

A **Failed** job shows the cause in its details, with what to do. **Technical detail** shows the message received.

<img src="../images/en/07-tracking-jobs/03-error.webp" alt="Details of a failed job: error message, technical detail and Restart button" width="400">

If the transfer is what failed, the job stays **Ready**: the links can be used. Test the destination in **Settings**, then send the job again.

<img src="../images/en/07-tracking-jobs/04-send-failed.webp" alt="Destination tab of a ready job whose sending failed: state of the sending and message explaining the cause" width="400">

## Known limits

- Right after a submission, the status reads “Started” for a few seconds.
- The **Technical** tab shows raw values for the output mode and the provider status, such as `single` or `downloaded`, in every language.
- A torrent refused by Real-Debrid can stay **Downloading**: delete it.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/07-suivre-les-jobs.md)

← Previous: [6. Links-only mode](06-links-only-mode.md) · Next: [8. Prowlarr search](08-prowlarr-search.md) →
<!-- nav:end -->
