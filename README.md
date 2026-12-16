# TRACEGUARD

Cybersecurity intelligence and threat-investigation platform. Collects normalized security events, learns what is normal per entity, flags deviations.

Final-year project by M. Jaisun Reddy (UID 111724016032) and V. Murari (UID 111724016044).

## Milestones

M1 detects and explains. M2 adds proposed containment actions, analyst decisions, immutable audit. M3 learns normal relationships and flags unseen ones. M4 links findings into attack paths mapped to MITRE ATT&CK. M5 runs an approved action through a simulated executor and builds an incident report. M6 turns the demo into a real product: org sign-up, roles, hashed passwords, revocable sessions, ingest API keys, tenant isolation, Alembic on Postgres. M8 adds real-action connectors (webhook + allowlisted command), off by default.

## Quick start (Docker)

```bash
docker compose up --build
docker compose exec api python -m app.seed
curl http://localhost:8000/api/health
```

Starts Postgres 16 and FastAPI. API runs `alembic upgrade head` then uvicorn. Seed prints the demo owner password once.

## Backend without Docker

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export DATABASE_URL=sqlite:///./traceguard.db
.venv/bin/alembic upgrade head
.venv/bin/python -m app.seed
.venv/bin/uvicorn app.main:app --reload
```

## Demo login

Org `TRACEGUARD Demo` (slug `demo`), owner `owner@demo.traceguard.local`, password printed once. Three activity users (alice/Finance, bob/Engineering, carol/HR) plus srv-01 and 7 days of normal activity with 5 injected attack-like events.

## Accounts and roles

Session token via `Authorization: Bearer <token>`. Passwords bcrypt (cost 12). Sessions: 12h idle or 7d total. Lockout after 5 failures for 15 min (429 + Retry-After). Invites: one-time code, 72h expiry.

Roles: viewer (read), analyst (+ decide, run engine), admin (+ manage users/keys/connectors), owner (+ manage org). Last owner cannot be demoted/removed.

## Ingest API keys

`POST /api/ingest-keys` with `{"name"}` returns the key once. Send in `X-API-Key` on `POST /api/ingest`. Revoked keys return 401. Key tracks last_seen_at, last_seen_host, events_received.

## Tenant isolation

Every table has org_id. Every route filters by the session's org. Other org's object returns 404.

## Connectors (M8)

Webhook and allowlisted command. Off by default (disabled, dry-run on, EXECUTION_DRY_RUN true). Managed from Settings -> Connectors by admins/owners. Every run is audited.

## Production deploy (Piece 4)

See DEPLOY.md. Short version:

```bash
cp .env.production.example .env.production
# edit DOMAIN, POSTGRES_PASSWORD, SECRET_KEY, CORS_ORIGINS
make up
docker compose -f docker-compose.prod.yml --env-file .env.production exec api python -m app.create_owner
```

Backups: `./scripts/backup.sh ./backups 14`. Restore: `./scripts/restore.sh <file>`.

Keep EXECUTION_DRY_RUN=true. Demo seed does not run in production; use app.create_owner.

## Flutter client (web + Android)

Web:

```bash
cd flutter_client
flutter pub get
flutter build web --release --dart-define=API_BASE_URL=https://yourdomain
```

Android (debug):

```bash
cd flutter_client
flutter build apk --debug
```

Android (release, signed):

```bash
cd flutter_client
# 1. Create a keystore once (never commit it):
#    keytool -genkey -v -keystore android/traceguard-release.jks \
#      -keyalg RSA -keysize 2048 -validity 10000 -alias traceguard
# 2. Copy android/key.properties.example to android/key.properties and fill it in.
# 3. Build:
flutter build apk --release --dart-define=API_BASE_URL=https://yourdomain
flutter build appbundle --release --dart-define=API_BASE_URL=https://yourdomain
```

Application id: `com.traceguard.app` (set in `android/app/build.gradle`). App name: TRACEGUARD. Min SDK follows the Flutter default (`flutter.minSdkVersion`). Signing values come from `android/key.properties` (never committed; template at `android/key.properties.example`).

Point the app at a server with `--dart-define=API_BASE_URL=https://...`. When omitted, the app uses the page origin (web) or `http://localhost:8000` (dev).

Icons and splash: source images are `flutter_client/assets/icon.png` (1024x1024) and `flutter_client/assets/icon_foreground.png` (transparent, inside the adaptive safe area). Regenerate Android/web icons and splash after editing them:

```bash
cd flutter_client
dart run flutter_launcher_icons
dart run flutter_native_splash:create
```

Release checklist: keep `EXECUTION_DRY_RUN=true`; bump version in `pubspec.yaml`; create the keystore; fill `key.properties`; build the appbundle; upload to Play Console.

## Tests

```bash
cd backend && .venv/bin/pytest -q
```

108 tests: ingest, engine, API, approvals, footprint, paths, execution, reports, auth, roles, isolation.

## Restore full README

Concise version. Full 61 KB README with folder tree preserved in commit 739d0b332cc04bd0721f25fe2a69ba8f571e5b8c:

```bash
git checkout 739d0b332cc04bd0721f25fe2a69ba8f571e5b8c -- README.md
```
