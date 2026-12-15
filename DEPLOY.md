# TRACEGUARD production deploy (one small server)

## VPS requirements
- Ubuntu 22.04 or 24.04, 2 vCPU, 4 GB RAM, 40 GB disk.
- Docker and Docker Compose v2 installed.
- A domain name pointing at the server IP (A record).

## DNS
Create an A record: `traceguard.example.com -> <server IP>`.
Wait for it to resolve before the first deploy (Caddy needs it for the certificate).

## First deploy
1. Clone the repo on the server:
   ```
   git clone https://github.com/JasonRedd/Trace-Guard.git
   cd Trace-Guard
   ```
2. Create the production env file:
   ```
   cp .env.production.example .env.production
   ```
   Edit `.env.production`:
   - `DOMAIN=traceguard.example.com`
   - `POSTGRES_PASSWORD=<long random>`
   - `SECRET_KEY=<openssl rand -hex 32>`
   - `CORS_ORIGINS=https://traceguard.example.com`
   - keep `EXECUTION_DRY_RUN=true`
3. Start the stack:
   ```
   docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build
   ```
4. Create the first owner (only when no owner exists):
   ```
   docker compose -f docker-compose.prod.yml --env-file .env.production exec api python -m app.create_owner
   ```
5. Open `https://traceguard.example.com` and sign in.
6. Create an ingest key under Data sources and install the collector agent.

HTTPS: Caddy obtains and renews the Let's Encrypt certificate automatically once DNS resolves and ports 80/443 are open.

## Update deploy
```
git pull
docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build
```
Migrations run on container start (`alembic upgrade head`).

## Rollback
To a previous commit:
```
git checkout <commit>
docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build
```
To a previous image: tag images before deploy (`docker tag ...`), then `docker compose up` with the old tag. Keep the database volume; only the app image changes.

## Rotate secrets
1. Update `.env.production` (SECRET_KEY, POSTGRES_PASSWORD, CONNECTOR_SECRET_KEY).
2. Restart: `docker compose ... up -d`.
3. Rotating POSTGRES_PASSWORD also requires updating the database user password:
   `ALTER USER traceguard WITH PASSWORD '...';`
4. Rotating CONNECTOR_SECRET_KEY invalidates sealed connector secrets; re-enter them.

## Check logs
```
docker compose -f docker-compose.prod.yml --env-file .env.production logs -f api
```
Each line includes a request_id. Pass `X-Request-ID` to correlate.

## Backups
Nightly (cron):
```
0 2 * * * cd /opt/traceguard && ./scripts/backup.sh ./backups 14
```
Restore:
```
./scripts/restore.sh ./backups/traceguard_YYYYMMDDTHHMMSSZ.sql.gz
```

## What to back up besides Postgres
- The Postgres volume (pgdata) via pg_dump.
- `.env.production` (secrets) in a secure store.
- Connector key file if `CONNECTOR_SECRET_KEY` is empty (`/app/.connector.key` inside the container volume).
- Uploaded files if any (none by default).

## Public surfaces
Only `/`, `/api/health`, register, login, invite accept and key-authenticated ingest are public.
Docs are off unless `DOCS_ENABLED=true`.
