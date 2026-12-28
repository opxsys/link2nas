# Link2NAS Backlog

This document lists future ideas and technical improvements that are intentionally outside the current release scope.

These items are not required for the current stable release. They may be revisited later if the project grows, if production usage requires them, or if contributors want to work on them.

## V3 / Near-term

The defects found while writing the user guide are kept here as candidates for a corrective v3.7.0-beta.12.

### Readable name for `.torrent` jobs that were not started

A job created from a `.torrent` file takes its list name from the provider payload. Until the job has been started, there is no payload, so lists show the job identifier (`_display_name` in `backend/services_v2/job_support/list_fields.py`). The uploaded file name is not stored.

**Possible fix:** keep the file name (or the name inside the torrent metadata) at creation time and use it as a fallback. This changes what the backend stores, not the response shape.

---

### Destination send errors reported as provider errors

On creation with automatic start and send, an exception raised by `send_to_destination` is caught by the same handler as a start failure: the job is marked `failed` and the message comes from `safe_provider_error_message` (`backend/routes_v2/jobs_support/create_routes.py`, both creation routes). Only permission refusals are handled apart. The job may have been started correctly, and the message points to the wrong service. Found by reading the code; not reproduced against a real destination.

**Possible fix:** handle the destination step separately, leave the job in its provider state and record the failure in the `destination_*` fields (`apply_destination_failure`). This is a change of business behaviour and needs its own tests.

### Prowlarr results are not shared between web processes

The search results are kept in memory by the process that answered the search (`backend/services_v2/prowlarr_result_cache.py`). With `WEB_CONCURRENCY` above 1, adding a result can reach another process and be refused with “Result not found or has expired” although the search has just been made. The default, one process, is not affected. Present in beta.10; seen on a throwaway instance started with two processes.

**Possible fix:** keep the results in Redis, with the same lifetime and the same user check.

### Saving a provider profile resets the fields left out

`POST /api/v2/providers` rewrites the whole profile: without `name`, the profile takes the label of its type (“Real-Debrid”), and without `account_expires_at`, the stored expiry date is erased. Up to beta.10 the interface did this on “Enable”, “Disable” and “Set as default”, and erased the date when a profile was edited. The beta.11 interface now sends both; API clients that leave them out are still affected.

**Possible fix:** keep the stored value of a field that is absent from the request. This changes what the endpoint does and needs its own tests.

### Password rules cannot be shown before entry

The password policy (minimum length, required kinds of characters) is only readable by an administrator (`/api/v2/admin/app-settings/security`). The invitation, reset, first-account and password-change pages therefore learn a rule only when the server refuses a password. They translate that refusal, one rule at a time.

**Possible fix:** expose the password policy, and nothing else of the security settings, on a public route. This adds an endpoint.

### Events are written in English by the server

Notification and system events store their title and message as English sentences. The interface translates the ones it knows; a message that carries the text of an exception keeps it in English, and e-mails, Gotify and webhooks receive the English sentences.

**Possible fix:** store a code and its values next to the sentence, and translate at delivery in the recipient’s language. This changes what the backend stores.

### Job status `started` has no label

Right after a job starts, its status is `started` (`backend/services_v2/job_support/provider_start.py`) until the next refresh. `frontend-next/src/components/status/StatusBadge.tsx` has no entry for it, so the interface shows the raw word “Started” with the unknown-status icon, in French as in English. Present in beta.10.

The status filter of the Jobs page does the same for every status missing from `JOB_STATUS_OPTIONS` (`frontend-next/src/pages/Jobs/jobs.utils.ts`), for instance `started` or `waiting_files_selection`.

**Possible fix:** add a `started` entry with its translation key and icon, and build the filter labels from the badge table. Frontend only.

### Local storage cannot be allowed in single-user mode

A local destination needs the local space permission (`can_use_local_space`), which is off by default. It is granted in Administration, Users. In single-user mode (`LINK2NAS_SINGLE_USER_MODE=true`) that section is hidden and the user API answers 403, so only the Synology destination can be used. Present in beta.10.

**Possible fix:** give the permission to the single user, or let that user set it. This changes a permission rule and needs a decision.

### The public page of a personal space is in French only

`routes_v2/public_files.py` writes the page of `/u/<slug>/` in French (`<html lang="fr">`, “Espace de …”, “dossier(s)”, “fichier(s)”, “Espace public”), whatever the language of the owner or of the visitor. Seen while taking the English screenshots of the user guide.

**Possible fix:** choose French or English from the owner's preferred language, or from `Accept-Language`.

### Destination tab shows the failure message in English

The Destination tab of a job prints `destination_message` through `stateWords` (`lib/serverMessages/states.ts`), which has no rule for any of the messages of `classify_destination_error_message` (`job_support/destination_failure.py`): certificate, unavailable, connection, write access, authentication, missing folder and the generic one stay in English in the French interface. The error box above the tabs is translated (`JobError.tsx`). Already in beta.10, which translated no server message.

**Possible fix:** translate the field with the same rules as the error box, keeping the raw text under “Technical detail”; check every message of the classifier in French and English. No API change.

### Technical tab shows raw codes for output mode and provider status

The Technical tab of a job prints `output_mode` and `provider_status` as stored (`frontend-next/src/pages/Jobs/detail/TechnicalTab.tsx`), so the French interface shows for instance “Mode de sortie : single” and “Statut fournisseur : downloaded”. Seen in production on beta.11; present in beta.10.

Every value of both fields has to be covered, in French and in English, not only the two reported:

- `output_mode`: `single`, `per_file`, or empty until the links are obtained.
- `provider_status` set by Link2NAS: `submitted`, `files_selected`, `unrestricted`, `failed`, or empty.
- `provider_status` from Real-Debrid, passed through as received. Its API documentation lists `magnet_error`, `magnet_conversion`, `waiting_files_selection`, `queued`, `downloading`, `downloaded`, `error`, `virus`, `compressing`, `uploading`, `dead`; check that list again when fixing.
- `provider_status` from AllDebrid (`_map_status` in `alldebrid_provider.py`): `queued`, `downloading`, `magnet_conversion`, `uploading`, `downloaded`, `error`.

**Possible fix:** translate both fields in the interface and keep the raw value visible beside the label, for diagnosis. An unknown value stays as received. No change to the API.

### The in-app Prowlarr guide gives a wrong URL base

Settings, Prowlarr, “Send from Prowlarr” says to set the URL Base to `/api/qbt` (`prowlarrStep5` in `i18n/fr.ts` and `en.ts`). The compatible API is served under `/qbittorrent/api/v2`, so the value is `/qbittorrent`: with `/api/qbt`, or with no URL base, the client cannot sign in (checked on a throwaway instance). `docs/PROWLARR.md` does not mention the field. Present in beta.10.

**Possible fix:** correct both translations and add the field to `docs/PROWLARR.md`. Text only.

### Wording defects in the interface

Seen while writing the user guide.

Introduced in beta.11:

- English: the menu calls the system page “System Status” (`navMaintenance`) while its title reads “System state” (`maintTitle`).
- Job actions: when the server message is not one the interface knows, the error reads “Échec de l’action : Échec de l’action : (…)”, the label twice: `jobWords` (`lib/serverMessages/jobs.ts`) falls back to the label that `JobDetailsSheet.tsx` already prints.

Already present in beta.10:

- Destination list: the user name line reads “Utilisateur :: …” (“User:: …”), the colon being both in `labelUser` and in `DestinationRow.tsx`.
- Notification channel dialog: “(optional)” is not translated (`NotifChannelModal.tsx`).
- Settings, French: “Configurez votre link2nas instance.” (word order of `settingsDescPre` and `settingsDescPost`).
- Accessibility, French: “Palette teinte chaud” instead of “Palette à teintes chaudes” (`themeDescColorblind`).
- Accessibility: the Light theme is described as the default (`themeDescLight`), while a new account gets Auto.
- Accessibility: the hint under the themes places the Account menu “at the top right” (`themeMenuHint`); on a computer it is at the bottom of the side menu.
- New job: the field says it accepts “torrent URLs” (`magnetLinksHint`), but any `http(s)` address, including one ending with `.torrent`, is treated as a direct link (`detect_source_type`).

### “Auto-unrestrict links” does not stop link generation

Turning the setting off only stops the scheduler from retrying jobs left in `downloaded`. A refresh that finds the provider finished still calls `unrestrict_job` (`job_support/refresh.py`), so links are generated anyway, whether the refresh is automatic or manual. Present in beta.10.

Possible fix: have the refresh honour the setting, or rename the setting after what it does.

### `CLEANUP_ENABLED` is not documented

`config.py` reads `CLEANUP_ENABLED` (default `true`), but neither `docs/CONFIGURATION.md` nor `.env.example` mentions it. The user guide (chapter 15) does.

### A super admin can lock everyone out of the administration

`POST /api/v2/admin/users/<id>/disable` and the delete route refuse the caller’s own account, but `PATCH /api/v2/admin/users/<id>` accepts `is_super_admin: false` and `is_active: false` on it, and nothing keeps at least one active super admin. The Edit window of the Users section allows it. Checked on a throwaway instance; present in beta.10.

**Possible fix:** refuse on one’s own account what the dedicated routes refuse, or any change that would leave no active super admin. Backend.

### Real-Debrid `magnet_error` and `virus` leave a job “downloading”

`map_provider_status` (`backend/services_v2/job_support/status_actions.py`) turns every status it does not know into `downloading`. `magnet_error` and `virus`, which are failures, are not in its list, so such a job would keep the “Downloading” status; only the provider status on the Technical tab shows the failure. Present in beta.10. Found by reading the code; not reproduced against the provider.

**Possible fix:** map both to `failed`. This changes business behaviour and needs its own tests.

---

### PostgreSQL schema initialization lock / migration runner

All four application services (`web`, `worker`, `scheduler`, `local-download-worker`) call `create_app()` on startup. `create_app()` may apply `schema_postgres.sql` to initialize the database. On a fresh `postgres_data` volume, this creates a race condition: multiple processes attempt to create the same PostgreSQL types concurrently, causing a `UniqueViolation` on `pg_type`.

**Current workaround:** the Compose files delay background services by `LINK2NAS_STARTUP_DELAY_SECONDS` (default: 20 seconds). This gives `web` time to complete schema initialization before `worker`, `scheduler`, and `local-download-worker` start. The delay is currently present in `docker-compose.yml`, `docker-compose.ghcr.yml`, and `docker-compose.postgres.yml`.

**Correct fix:** Wrap the schema init path with `pg_advisory_xact_lock()` on the same connection that executes `schema_postgres.sql`. Only one process will hold the lock at a time; others will wait and then no-op because the schema already exists. Requirements:

- The advisory lock and the schema SQL must share the same connection or transaction.
- Rollback or a clear failure message on error.
- SQLite path is unaffected.
- After this is implemented, the startup delay in the Compose files can be reduced to 0 or removed.

**Future extension:** Versioned schema migrations (e.g. a dedicated `schema-init` service or a lightweight migration table) would replace the current single-file apply-on-startup approach and eliminate the race entirely.

---

### Version number from CI / GitHub release

`APP_VERSION` defaults to `"unknown"` and is currently set manually as an environment variable in production. It is not injected automatically from the GitHub release tag, CI pipeline, or Docker image build.

The recommended future state: `APP_VERSION` should be set at build time from the Git tag or GitHub Actions release context (e.g. `$GITHUB_REF_NAME` or `--build-arg APP_VERSION=...` in the Dockerfile), so the displayed version always matches the published release without requiring manual `.env` changes.

This is not required for the current release. It is tracked here so it is not forgotten.

---

## V5 / Future Product Backlog

### Advanced operational dashboard

Potential future improvement: build a richer operational dashboard focused on real system activity, not cosmetic metrics.

Possible widgets:

- active jobs;
- provider errors;
- destination errors;
- jobs ready but not sent;
- jobs waiting for file selection;
- links-only jobs;
- local transfer/download activity;
- DB status;
- Redis status;
- worker status;
- scheduler status;
- storage usage;
- SMTP status;
- cleanup status;
- dispatcher/orchestrator status.

This is not required for the current release because existing pages already expose the necessary operational information.

### Email delivery journal

Potential future improvement: add an email sending log in `Admin > Emails`.

The journal could track:

- transactional emails;
- announcement emails;
- recipient metadata where safe;
- send status;
- failure reason;
- timestamps;
- retry/error context.

This would likely require a new backend model/table and a dedicated admin UI.

### Better proxy/backend-down errors

Potential future improvement: improve frontend handling of proxy/backend failures such as HTTP 502, backend unavailable, or reverse-proxy errors.

The UI should show a clear message such as:

> Backend unavailable or proxy error. Please check the Link2NAS server.

Instead of a generic request failure.

### Production hardening for multi-worker deployments

Current recommendation for PostgreSQL deployments is to keep `WEB_CONCURRENCY=1` unless multi-worker mode has been explicitly validated.

Future hardening work could include:

- Redis-backed rate limiting required for all web workers;
- startup/init safety with multiple workers;
- database migration/init race protection;
- scheduler uniqueness guarantees;
- worker/scheduler monitoring;
- operational alerts;
- production documentation for validated multi-worker setups.

This is not required for small self-hosted deployments. A single web worker can still serve multiple users because long-running work is handled by separate worker, scheduler, and local-download-worker services.
