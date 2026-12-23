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
