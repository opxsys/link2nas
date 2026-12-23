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
