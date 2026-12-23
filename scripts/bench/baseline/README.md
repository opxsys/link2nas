# Reference measurements: 5d1c525 (v3.7.0-beta.9 code), 2026-12-23

Produced by `BENCH_REF=5d1c525 scripts/bench/run.sh sqlite|postgres [--browser]`
on a 4-core, 7 GB machine shared with other containers, Python 3.13.5,
PostgreSQL 16 in a local container. The browser file comes from the SQLite run.
Compare only with runs made on the same machine.

## Gunicorn conditions

`gunicorn -w 1` (sync worker), as in `docker-compose.yml`.

- `http-default-timeout`: no `-t`, so 30 s. HTTP 500 (worker killed) for 10 000
  jobs on SQLite, and from 1 000 jobs on PostgreSQL.
- `http`: `-t 900`, only so that slow responses can be measured. PostgreSQL at
  5 000 and 10 000 jobs was not measured over HTTP (internal call over 90 s).

## After the N+1 removal: 5467405

Same machine and conditions, `5467405-*.jsonl`. Every size now answers within the
default 30 s timeout on both databases.

```bash
scripts/bench/compare.py scripts/bench/baseline/5d1c525-sqlite.jsonl scripts/bench/baseline/5467405-sqlite.jsonl
```

## After the SQL filter, counters and indexes: bb4d234

`bb4d234-*.jsonl`, compared with `5467405-*.jsonl`. control-center and the status
filter are faster; the full list and its payload are unchanged.

## Paginated list: d427a4a, against b51541a

`http-page`, `writes` and `startup` lines. The b51541a files are the same code
base without the endpoint and the derived columns, for the write cost.

No index was added for sorting or facets. Measured at 10 000 jobs, indexes on
provider/destination/name, name, size and update date gained 10 to 30 ms on
queries already under 60 ms, and grew the job indexes from 16 to 25 MB
(SQLite) and 15 to 26 MB (PostgreSQL); median write times moved by 0 to 12 %.

The SQLite worker's resident memory grows with use (up to about 270 MB after
8 000 searches over HTTP). It is not a leak: the Python heap stays flat and
`malloc_trim` returns the process to its idle size.

## Jobs page: `ui-lot4-{before,after}-*.jsonl`

`scripts/tests/run_jobs_ui_test.sh`, medians of 5 runs in headless Chromium,
times taken inside the page. "Before" is the build of c87d627 (whole list,
filtered in the browser) against the same backend.

`search_ms` of the new page includes its 300 ms debounce. At 10 000 jobs the
previous page rendered 131 701 elements and the tab crashed on the next action
(seen on every attempt); it was therefore not measured again at that size.
