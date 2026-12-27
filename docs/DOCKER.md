# Docker Deployment

Link2NAS ships with a Docker Compose configuration that runs all required services: Redis, the web application, the main job worker, the scheduler, and the local-download worker.

Three compose files are provided:

| File | Description |
|---|---|
| `docker-compose.ghcr.yml` | Fresh deployment from the published GHCR image — SQLite + Redis |
| `docker-compose.yml` | Local source build — SQLite database |
| `docker-compose.postgres.yml` | PostgreSQL override — use together with the base file |

Use `docker-compose.ghcr.yml` when validating or deploying a released image. Use `docker-compose.yml` when building from a local source checkout.

---

## Prerequisites

- [Docker](https://docs.docker.com/get-docker/) 20.10+
- [Docker Compose](https://docs.docker.com/compose/) v2 (the `docker compose` plugin)

---
## Quick start — GHCR image, SQLite + Redis

This is the recommended path for a fresh deployment from a released image. It does not build the image locally.

Replace `<TAG>` with the release tag you want to deploy (e.g. `vX.Y.Z`). Available tags: [github.com/opxsys/link2nas/releases](https://github.com/opxsys/link2nas/releases).

```bash
# 1. Create the deployment directory
mkdir -p /opt/link2nas
cd /opt/link2nas

# 2. Download the release Compose file
curl -fsSL -o docker-compose.ghcr.yml \
  https://raw.githubusercontent.com/opxsys/link2nas/<TAG>/docker-compose.ghcr.yml

# 3. Download the Docker environment sample
curl -fsSL -o .env.sample \
  https://raw.githubusercontent.com/opxsys/link2nas/<TAG>/.env.docker.sample

# 4. Create and edit the private environment file
cp .env.sample .env
nano .env

# 5. Start the stack
docker compose -f docker-compose.ghcr.yml up -d

# 6. Check service status
docker compose -f docker-compose.ghcr.yml ps
```

Set at least these values before first start:

```env
FLASK_SECRET_KEY=<strong-random-string>
V2_SECRET_ENCRYPTION_KEY=<fernet-key>
PUBLIC_BASE_URL=http://<server-ip>:5000
```

The image tag pulled matches the `LINK2NAS_IMAGE` variable in your `.env`. If not set, `docker-compose.ghcr.yml` defaults to `ghcr.io/opxsys/link2nas:latest`. To pin a specific release, set:

```env
LINK2NAS_IMAGE=ghcr.io/opxsys/link2nas:<TAG>
```

The expected services are:

- `link2nas-redis`
- `link2nas-web`
- `link2nas-worker`
- `link2nas-scheduler`
- `link2nas-local-download-worker`

The web interface is available at `http://<server-ip>:5000`.

---


## Quick start — local source build, SQLite (default)

SQLite requires no external database. This mode builds the image from the local source checkout.

```bash
# 1. Copy and edit the environment file
cp .env.docker.sample .env

# 2. Required: fill in FLASK_SECRET_KEY and V2_SECRET_ENCRYPTION_KEY
#    See "Environment file" below

# 3. Build and start all services
docker compose up -d --build

# 4. Check that all containers are running
docker compose ps
```

The web interface is available at `http://localhost:5000` once the `web` service is healthy.

---

## Quick start — local source build, PostgreSQL

The PostgreSQL override adds a `postgres` service and switches all application services to use it.

```bash
# 1. Copy the PostgreSQL-specific environment sample
cp .env.docker.postgres.sample .env

# 2. Open .env and set all three required values before the first start:
#      FLASK_SECRET_KEY=<strong-random-string>
#      V2_SECRET_ENCRYPTION_KEY=<fernet-key>
#      POSTGRES_PASSWORD=<your-chosen-password>
#    Also update V2_POSTGRES_DSN so its password matches POSTGRES_PASSWORD exactly:
#      V2_POSTGRES_DSN=postgresql://link2nas:<your-chosen-password>@postgres:5432/link2nas_v2

# 3. Build and start all services with both compose files
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build

# 4. Check that all containers are running
docker compose -f docker-compose.yml -f docker-compose.postgres.yml ps
```

**Important:** The PostgreSQL password is written into the `postgres_data` volume the first time the container starts. See [PostgreSQL password management](#postgresql-password-management) below for what happens if you need to change it after that.

#### Background service startup delay

On a fresh deployment, the `web` container may need a few seconds to initialize the database schema before background workers start.

The Compose files apply a configurable delay to the three background services:

```env
LINK2NAS_STARTUP_DELAY_SECONDS=20   # default — set in .env
```

This delay applies to:

- `worker`
- `scheduler`
- `local-download-worker`

It is present in `docker-compose.yml`, `docker-compose.ghcr.yml`, and `docker-compose.postgres.yml`. It is especially important for fresh PostgreSQL deployments, but harmless for SQLite deployments.

This gives `web` time to complete schema initialization before the background services start. It is a temporary safeguard. The correct long-term fix is a `pg_advisory_xact_lock()` guard in the schema init path — tracked in [BACKLOG.md](BACKLOG.md).

If your host is slow, increase the value temporarily. Set it to `0` only if schema initialization ordering is otherwise guaranteed.

If you prefer to start services manually, use two steps:

```bash
# Step 1 — start infrastructure and web only
docker compose -f docker-compose.yml -f docker-compose.postgres.yml \
  up -d postgres redis web

# Wait for web to become healthy
sleep 20

# Step 2 — start background services
docker compose -f docker-compose.yml -f docker-compose.postgres.yml \
  up -d worker scheduler local-download-worker
```

## PostgreSQL password management

### Where the password is configured

The PostgreSQL password is configured exclusively in `.env`. Two values must always be identical:

```env
# Password embedded in the connection string used by the application
V2_POSTGRES_DSN=postgresql://link2nas:YOUR_PASSWORD@postgres:5432/link2nas_v2

# Password passed to the PostgreSQL container on first initialization
POSTGRES_PASSWORD=YOUR_PASSWORD
```

Both values must be set and must match before you run `docker compose up` for the first time on a clean `postgres_data` volume.

### Why changing `.env` alone is not enough after first start

The `POSTGRES_PASSWORD` variable is only read by the PostgreSQL container **once**, when the `postgres_data` volume is created for the first time. After that, the password is stored inside the volume. Changing `POSTGRES_PASSWORD` in `.env` and restarting the containers does not update the password already written in the database — it is silently ignored.

If the password in `V2_POSTGRES_DSN` does not match the one in the database, all application services will fail to connect with an authentication error.

### Changing the password — development or test environment

If you have no data worth keeping, the simplest approach is to destroy the volume and let PostgreSQL reinitialize:

```bash
# Stop all services and delete the postgres_data volume (all data is lost)
docker compose -f docker-compose.yml -f docker-compose.postgres.yml down -v

# Update POSTGRES_PASSWORD and V2_POSTGRES_DSN in .env, then restart
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

### Changing the password — production environment

Never run `down -v` in production. Instead, change the password inside the running database, then update `.env`:

```bash
# 1. Open a psql session in the running postgres container
docker compose -f docker-compose.yml -f docker-compose.postgres.yml exec postgres \
  psql -U link2nas -d link2nas_v2

# 2. In the psql prompt, change the password
ALTER USER link2nas WITH PASSWORD 'your-new-password';
\q

# 3. Update both values in .env to the new password
#    V2_POSTGRES_DSN=postgresql://link2nas:your-new-password@postgres:5432/link2nas_v2
#    POSTGRES_PASSWORD=your-new-password

# 4. Restart the application services (not the postgres container itself)
docker compose -f docker-compose.yml -f docker-compose.postgres.yml restart web worker scheduler local-download-worker
```

---

## Environment file

Two sample files are provided:

| File | Use when |
|---|---|
| `.env.docker.sample` | SQLite deployment (default) |
| `.env.docker.postgres.sample` | PostgreSQL deployment |

Copy the appropriate file to `.env` and set at minimum:

```env
# Strong random string — minimum 20 characters
FLASK_SECRET_KEY=<strong-random-string>

# Valid Fernet key — generate with:
# python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
V2_SECRET_ENCRYPTION_KEY=<fernet-key>

# Public-facing URL (used in email links, optional for local-only use)
PUBLIC_BASE_URL=http://localhost:5000
```

The Docker-specific paths (`DATA_DIR`, `TEMP_DIR`, `LOG_DIR`) are pre-configured in `.env.docker.sample` to match the container volume mounts — do not change them without also adjusting the volume configuration.

Redis connection variables (`REDIS_HOST=redis`, `REDIS_PORT=6379`) are set by the compose file itself and do not need to be in `.env`.

### Redis host kernel setting

Redis can log this warning on Linux hosts:

```text
WARNING Memory overcommit must be enabled!
```

This is a host kernel setting, not a Link2NAS application error. Enable it on the Docker host to avoid Redis persistence issues under memory pressure.

Apply it immediately:

```bash
sudo sysctl vm.overcommit_memory=1
```

Persist it across reboots:

```bash
echo 'vm.overcommit_memory=1' | sudo tee /etc/sysctl.d/99-link2nas-redis.conf
sudo sysctl --system
```

Verify:

```bash
sysctl vm.overcommit_memory
```

Expected output:

```text
vm.overcommit_memory = 1
```

See [CONFIGURATION.md](CONFIGURATION.md) for the complete variable reference.

---

## Services

| Service | Container | Description |
|---|---|---|
| `redis` | `link2nas-redis` | Redis 7, AOF persistence enabled |
| `web` | `link2nas-web` | Gunicorn web application, port 5000 |
| `worker` | `link2nas-worker` | Main RQ job worker (debrid jobs, orchestration) |
| `scheduler` | `link2nas-scheduler` | Periodic job scheduler |
| `local-download-worker` | `link2nas-local-download-worker` | Local storage download queue processor |
| `postgres` *(optional)* | `link2nas-postgres` | PostgreSQL 16 (only with the postgres override) |

All application services share the same image. With `docker-compose.yml`, the image is built from the project `Dockerfile`. With `docker-compose.ghcr.yml`, the image is pulled from GHCR. Only `redis` (and optionally `postgres`) use external images.

### Start order

- `redis` starts first.
- `web` starts after `redis`. The other services wait for `web` to start.
- `worker`, `scheduler`, and `local-download-worker` start after `web` (and `postgres`, when using the PostgreSQL override).

The `web` service exposes a health check at `GET /health` (interval: 30s, timeout: 5s, retries: 3).

---

## Monitoring endpoints

These endpoints are available without authentication and are suitable for health monitoring and startup validation:

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Returns `{"ok": true}` with HTTP 200. Used by Docker and any external monitor. |
| `/api/v2/setup/status` | GET | Returns `{"setup_required": true/false}`. Useful to verify the app is up and the database is accessible. Returns `setup_required: true` when no admin account exists yet. |

**Note:** `/api/status` is **not** a valid endpoint in this application — it is not registered and will return HTTP 404. Use `/health` for liveness checks and `/api/v2/setup/status` for a deeper application-level check.

```bash
# Liveness check
curl -fsS http://localhost:5000/health

# Application-level check (database + setup state)
curl -s http://localhost:5000/api/v2/setup/status
```

---

## Volumes

| Volume | Mount point | Contents |
|---|---|---|
| `link2nas_data` | `/app/data` | SQLite database, user data, uploaded torrents |
| `link2nas_downloads` | `/app/downloads` | Local destination downloads |
| `link2nas_tmp` | `/app/tmp` | Temporary files during processing |
| `link2nas_logs` | `/app/logs` | Application log files |
| `redis_data` | *(Redis internal)* | Redis AOF data |
| `postgres_data` *(optional)* | *(PostgreSQL internal)* | PostgreSQL data directory |

All volumes are Docker-managed named volumes. They persist across container restarts and `docker compose down`.

**To destroy all data and start fresh** (irreversible — development and testing only):
```bash
docker compose down -v
# For PostgreSQL:
docker compose -f docker-compose.yml -f docker-compose.postgres.yml down -v
```

Do not use `down -v` in production. See [PostgreSQL password management](#postgresql-password-management) for the production procedure to change credentials without data loss.

---

## Choosing a deployment mode

Choose the deployment mode **before the first startup** on a clean volume. Do not change it on an existing production database.

| Mode | Variable | Behaviour |
|---|---|---|
| **Multi-user** (default) | `LINK2NAS_SINGLE_USER_MODE=false` | Setup wizard on first run; login required; full Admin UI |
| **Single-user** | `LINK2NAS_SINGLE_USER_MODE=true` | No setup wizard; no login; fixed auto-created super admin account |

In single-user mode, the auto-created account may have no password hash. If you later switch to multi-user mode on the same database, that account may be unusable for login. **Switching modes on an existing database is not a supported migration path.**

To reset and start fresh (all data lost — test environments only):
```bash
docker compose down -v   # destroys all volumes
# Edit .env, then:
docker compose up -d --build
```

**Before purging volumes in any environment:**
- Save your `.env` file — it contains secrets that cannot be recovered.
- Back up any data you want to keep.
- Do not delete `docker-compose.yml` or `.env` — only the volumes.

See [CONFIGURATION.md](CONFIGURATION.md) for the full single-user / multi-user mode documentation.

---

## First setup

On first run in multi-user mode, Link2NAS detects an empty database and redirects to a setup page.

1. Open `http://localhost:5000` in your browser.
2. The setup page will appear automatically.
3. Create the first **Super Admin** account.
4. Log in and go to **Settings** to configure:
   - A debrid provider (RealDebrid or AllDebrid)
   - A destination (links-only, local storage, or Synology NAS)

In single-user mode, steps 2 and 3 are skipped — the app loads directly without a setup or login screen.

---

## Useful commands

For GHCR deployments, add `-f docker-compose.ghcr.yml` to the commands below, for example:

```bash
docker compose -f docker-compose.ghcr.yml ps
docker compose -f docker-compose.ghcr.yml logs -f
docker compose -f docker-compose.ghcr.yml restart worker
```

For local source-build deployments:

```bash
# View logs for all services
docker compose logs -f

# View logs for a specific service
docker compose logs -f web
docker compose logs -f worker

# Restart a specific service
docker compose restart worker

# Rebuild and restart after a code change
docker compose up -d --build

# Open a shell in the web container
docker compose exec web bash

# Stop all services (volumes preserved)
docker compose down

# Stop all services and destroy all volumes (data loss)
docker compose down -v
```

---

## Upgrading

### GHCR deployment

Update `docker-compose.ghcr.yml` to the target image tag, then pull and restart:

```bash
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d
```

### Local source-build deployment

```bash
# Pull the latest code
git pull

# Rebuild and restart
docker compose up -d --build
```

The database schema is applied automatically on startup. No manual migration step is required.

**Before upgrading in production:**
- Back up the `link2nas_data` volume (see Backup below).
- Back up `V2_SECRET_ENCRYPTION_KEY` from your `.env` file.
- Read the "Before upgrading" part of the [release notes](RELEASE_NOTES.md). beta.11 changes only the web
  interface and migrates nothing from beta.10. Coming from beta.9 or earlier, the database is still migrated at
  the first start, and a very large PostgreSQL database does not answer until that is done.

---

## Backup

Back up both the data volume and the encryption key together. A database backup without the matching `V2_SECRET_ENCRYPTION_KEY` cannot decrypt stored credentials and is not useful for recovery.

```bash
# Export the SQLite database from the volume
docker run --rm \
  -v link2nas_data:/data \
  -v "$(pwd)":/backup \
  alpine cp /data/link2nas_v2.sqlite3 /backup/link2nas_backup_$(date +%Y%m%d).sqlite3

# For PostgreSQL: dump from the postgres container
docker compose exec postgres pg_dump -U link2nas link2nas_v2 > link2nas_backup_$(date +%Y%m%d).sql
```

Store the backup file and `V2_SECRET_ENCRYPTION_KEY` in a secure, separate location.

---

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for a full list of symptoms and solutions.

| Symptom | Likely cause |
|---|---|
| `web` container exits immediately | `FLASK_SECRET_KEY` or `V2_SECRET_ENCRYPTION_KEY` is missing or a placeholder |
| Jobs remain `queued` | `worker` container is not running or crashed — check `docker compose logs worker` |
| Local downloads not progressing | `local-download-worker` container is not running |
| `connection refused` to Redis | `redis` container is not healthy — check `docker compose ps` |
| PostgreSQL not ready | `postgres` healthcheck not passing — wait a few seconds and retry |
| Port 5000 not reachable | Check that the `web` container is healthy: `docker compose ps` |

## Publishing a version (maintainers)

Pushing a tag `vX.Y.Z` or `vX.Y.Z-(alpha|beta|rc).N` runs the Docker workflow:

1. **Plan.** The tag name is checked and `docs/RELEASE_NOTES.md` must have a
   `## <tag>` section.
2. **Tests** of the same commit (`.github/workflows/tests.yml`).
3. **Candidate.** The image is pushed by digest, without any tag, and smoke
   tested with SQLite and PostgreSQL (`scripts/ci/smoke_image.sh`).
4. **Tags.** That digest gets the version and `sha-<commit>` tags, and `latest`
   when the version is the highest of all tags, betas included. Running an older
   tag again does not move `latest` back.
5. **GitHub Release**, a prerelease for alpha, beta and rc. An existing release is
   left as it is, so a failed run can simply be run again.

A failure stops the following steps. A rejected candidate stays in GHCR as an
untagged version. Running the workflow by hand on a branch publishes the branch
name and `sha-<commit>` tags only, and no release.

`scripts/tests/run_publish_test.sh [tag]` rehearses steps 3 and 4 against a
registry on your machine; nothing is sent to GHCR.
