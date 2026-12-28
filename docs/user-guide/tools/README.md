# Maintaining the user guide

The guide lives in `docs/user-guide/`: one folder per language, screenshots in
`images/<language>/<chapter>/`. It is written for GitHub and uses only what a
GitHub Pages site would also render (relative links, plain HTML images).

## Prerequisites

- Node.js 20 or later, `git`, `curl`, `redis-server`;
- the Python virtualenv of the repository (`.venv`, with `requirements.txt`);
- the browser tools of the end-to-end tests: `(cd scripts/tests/e2e && npm ci)`,
  then `npx playwright-core install chromium` from that directory, or set
  `CHROMIUM_PATH` to an existing Chromium.

## Updating the guide for a new version

1. Set `version` in [chapters.json](chapters.json).
2. Check out the code of that version and build the frontend:
   `(cd frontend-next && npm ci && npm run build)`.
3. Take the screenshots again, all of them or one scenario:

   ```bash
   docs/user-guide/tools/capture.sh
   docs/user-guide/tools/capture.sh 02-first-run
   ```

4. Look at every changed image, then update the text of both languages.
5. Regenerate the navigation and run the checks:

   ```bash
   node docs/user-guide/tools/nav.mjs
   node docs/user-guide/tools/check.mjs
   ```

A scenario that no longer finds a label or a button stops with an error: the
interface changed, and the chapter must be reviewed.

## How the screenshots are made

`capture.sh` starts one throwaway instance per scenario and per language
([instance.sh](instance.sh)): empty SQLite database, private Redis, web server,
a simulated Real-Debrid ([fake_debrid.py](fake_debrid.py)) and a simulated
Prowlarr ([fake_prowlarr.py](fake_prowlarr.py)).

- No request leaves the machine and no real account is used.
- All data is fictional. The instance and its database are deleted afterwards.
- Port 5000 is never used.
- What would describe the machine (local address, data folders, disk size) is
  replaced by fictional values, in [shot.mjs](shot.mjs).

A scenario of [shots/](shots/) says which instance it needs in its first lines:

| Header | Instance |
|---|---|
| none | empty, with the scheduler running: first run, jobs that progress |
| `// instance: seeded` | filled by [seed.py](seed.py) and [seed_texts.py](seed_texts.py), scheduler stopped so that nothing moves |
| `// instance: seeded single-user` | the same, in single-user mode |

A new page or field to show usually means adding fictional data to `seed.py`.

The scenarios photograph the useful element, not the whole page, at 1.5× and
save WebP images. Dates and times shown by the application change from one run to
the next, so two runs do not give identical files: take the screenshots again
only when the interface changed, to keep the repository small.

## Writing rules

- Bold text is an exact interface label of that language, nothing else
  (`check.mjs` verifies it).
- Every image has a descriptive `alt` text and a `width` (its size in the
  application, or less).
- French addresses the reader as « vous ». Both languages have the same
  headings and the same images.
- File names and titles of the chapters are listed in `chapters.json`; the
  navigation between `<!-- nav:start -->` and `<!-- nav:end -->` is generated.
- Budget: 100 KiB per image, 5 MiB for all of them.
