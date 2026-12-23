# Jobs API benchmarks

```bash
scripts/bench/run.sh sqlite             # or: postgres (needs Docker)
scripts/bench/run.sh sqlite --browser   # also measures the built frontend
scripts/bench/compare.py before.jsonl after.jsonl
```

| Variable | Default | Meaning |
|---|---|---|
| `BENCH_REF` | working tree | commit, tag or branch to measure |
| `BENCH_SIZES` | `100 1000 5000 10000` | jobs per user (one user per size) |
| `BENCH_OUT` | the temporary directory | where `<backend>.jsonl` is written |
| `BENCH_GUNICORN_TIMEOUT` | `900` | `gunicorn -t` for the `http` measurements |
| `BENCH_HTTP_MAX_SECONDS` | `90` | skip `http` when one internal call is slower |

`--browser` needs `frontend-next/dist` and `npm ci` in `scripts/tests/e2e`.

## Isolation

The code is copied without `.env`, the environment is dropped, web and Redis
ports are random and never 5000, the database is new (SQLite file, or a
`postgres:16` `--rm` container). Every script refuses to run outside `run.sh`,
and only what the run started is stopped.

## What each phase means

- `internal`: Flask test client in one process. Exact SQL and connection counts;
  no network or gunicorn in the time.
- `http-default-timeout`: one request to `gunicorn -w 1` without `-t` (30 s
  worker timeout). Shows whether a default deployment can answer at all.
- `http`: `gunicorn -w 1 -t $BENCH_GUNICORN_TIMEOUT`. Median latency, worker CPU
  per request and worker peak RSS. The database server's CPU is not measured.
- `browser`: headless Chromium, Dashboard only, job list served from a captured file. The paginated Jobs page is measured by `scripts/tests/run_jobs_ui_test.sh`.

Data is synthetic: 80 % of jobs have 1 file, 15 % have 8, 5 % have 50.
Compare runs made on the same machine only.

## Upgrade test

`scripts/tests/run_upgrade_test.sh sqlite|postgres [old ref]` fills a database
with the code of `v3.7.0-beta.9`, starts the working tree on it, checks that
responses and rows are unchanged and prints the query plans of both versions.
It uses the same throwaway instance (`lib.sh`).

Runs work under `/var/tmp` (or `TMPDIR`) and leave only their results there, or
in `BENCH_OUT`: `supervise.sh` removes the rest on success, failure or
interruption. `L2N_KEEP_WORK=1` keeps the work directory.
