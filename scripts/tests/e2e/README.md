# Browser scenarios

24 Playwright scenarios against a throwaway Link2NAS built from the working tree:
the first administrator, protected routes, local, magic link, OIDC and identity
proxy sign-in, invitation,
password reset and e-mail verification links, what a plain user may reach,
navigation and settings, sign-out, and magnet links (submission, resume, other
tabs, return).

```bash
scripts/tests/e2e/run.sh
```

Requirements: Linux, Docker, git, Node.js 20.19 or later. The first run downloads
the Chromium build pinned by `playwright-core` (see `package.json`) into
`~/.cache/ms-playwright`; `CHROMIUM_PATH=/path/to/chromium` uses another browser.
On a machine without the browser's system libraries, run once
`npx playwright-core install-deps chromium` from this directory.

## Isolation

- The image is built from a copy of the working tree without `.env`.
- Web, Redis and SMTP sink run on an internal Docker network with no outbound
  access: no real provider or mail server can be reached. No named volume, no
  published port; the runner forwards a random `127.0.0.1` port.
- Accounts and secrets are generated for each run.
- The scenarios refuse an instance that is already set up, and port 5000.
- Containers, volumes, network and image are removed on exit, also on failure.
  Only then is the web log kept, in a temporary directory printed at the end.
  Docker's build cache is left in place.

A killed runner (`kill -9`) cannot clean up: remove what `docker ps -a` and
`docker network ls` show under the `l2n-e2e-` prefix.

## Simulated

- OIDC success: the provider exchange is answered by the test.
- Identity proxy success: the test says one is enabled and answers its sign-in.
  The refusal is the real server's.
- Magnet "return to the previous page": the provider is unreachable, so the
  successful answer is rewritten by the test. The failing case is real.
- The system's `magnet:` handler: the URL it would open is loaded directly.

Not covered: Firefox, single-user mode.
