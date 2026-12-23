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

## Polling

`UI_STEPS=pollmeasure`, `soak` and `polling` of
`scripts/tests/run_jobs_ui_test.sh`. One minute per page at 100, 1000 and 10000
jobs, before and after lot 6 (`baseline/polling-lot6-*.jsonl`); the request
counts do not depend on the number of jobs.

| Requests per minute | Before | After |
|---|---|---|
| Jobs, a job moving | 12 | 12 |
| Jobs, at rest | 12 | 2 |
| Jobs, tab hidden | 12 | 0 |
| Dashboard, a job moving | 36 | 36 |
| Dashboard, at rest | 36 | 6 |
| Dashboard, tab hidden | 36 | 0 |

React commits fall from 12 to 1 per minute when the answers do not change, and
main-thread time from 61–103 to 34–51 ms per minute while a job moves.

Soak (SQLite, 1000 jobs): 2641 DOM nodes and 396 listeners after 10 as after
200 visits, then six minutes of polling at 12 requests per minute.

## Loading

`UI_STEPS=loadmeasure` (`baseline/loading-lot7-*.jsonl`): Chromium, median of 5,
"wan" being 100 ms of latency and 10 Mbit/s.

| | Before | After |
|---|---|---|
| Static bytes, cold cache | 884 KB | 135 KB |
| Dashboard usable, wan, cold / warm | 1465 / 665 ms | 817 / 560 ms |
| Jobs usable, wan, cold / warm | 1382 / 571 ms | 731 / 474 ms |
| Sign-in usable, wan, cold / warm | 1153 / 330 ms | 473 / 225 ms |

On the local network the differences stay within a few frames.
`scripts/tests/run_docker_update_test.sh` covers updates of real images.
