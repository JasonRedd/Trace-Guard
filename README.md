# TRACEGUARD

TRACEGUARD is a cybersecurity intelligence and threat-investigation platform.
It collects normalized security events, learns what is normal for each entity,
and flags activity that deviates from that normal.

**Milestone 1 of 5: Foundation + Behaviour Intelligence.**
This milestone detects and explains. It has no blocking or containment actions.

Final-year project by **M. Jaisun Reddy** (UID 111724016032) and
**V. Murari** (UID 111724016044).

## What Milestone 1 includes

- Event ingest API that accepts one event or a list of normalized JSON events.
- PostgreSQL storage for assets, users, network flows, security events,
  learned baselines and anomalies.
- Behaviour Intelligence engine for three entity types: user, process and
  network flow.
- Anomaly API with the score, the reason and the evidence behind each flag.
- Flutter client with an anomaly list screen and an anomaly detail screen.
- Demo seed data so the app is never empty.

## Folder layout

```
.
├── docker-compose.yml        Postgres + API (one command)
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── pytest.ini
│   ├── app/
│   │   ├── main.py           FastAPI app, health and engine-run endpoint
│   │   ├── config.py         settings from environment variables
│   │   ├── database.py       SQLAlchemy engine and session
│   │   ├── models.py         assets, users, flows, events, baselines, anomalies
│   │   ├── schemas.py        normalized event contract and API responses
│   │   ├── ingest.py         POST /api/ingest and entity upsert
│   │   ├── seed.py           demo data generator (python -m app.seed)
│   │   ├── engine/
│   │   │   ├── baseline.py   learns median/MAD per entity and metric
│   │   │   ├── scoring.py    robust z-score, severity, helpers
│   │   │   └── behaviour.py  detection rules and engine run
│   │   └── api/
│   │       └── anomalies.py  GET /api/anomalies and detail endpoint
│   └── tests/                19 pytest tests (ingest, engine, API)
└── flutter_client/
    ├── pubspec.yaml
    ├── web/index.html
    └── lib/
        ├── main.dart
        ├── api_client.dart   HTTP client for the API
        ├── models.dart
        ├── ui.dart
        └── screens/
            ├── anomaly_list_screen.dart
            └── anomaly_detail_screen.dart
```

## Requirements

- Docker and Docker Compose (recommended path), or
- Python 3.12 and a PostgreSQL server for a manual backend start.
- Flutter SDK 3.3 or newer for the client.

## Run with Docker Compose

From the project root:

```bash
docker compose up --build
```

This starts:

- `db`: PostgreSQL 16 on `localhost:5432`
  (database `traceguard`, user `traceguard`, password `traceguard`);
- `api`: FastAPI on `http://localhost:8000`.

On the first start the API container seeds demo data and runs the engine.
Later starts skip seeding because events already exist.

Check the API:

```bash
curl http://localhost:8000/api/health
curl http://localhost:8000/api/anomalies
```

Interactive API docs: <http://localhost:8000/docs>

Load demo data again at any time (deletes existing rows):

```bash
docker compose exec api python -m app.seed --reset
```

### Run the backend without Docker

Use this path when Docker is not available. The API and the tests also run
without Postgres.

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

**Option A - local PostgreSQL.** Create the database and user once:

```bash
psql -U postgres -c "CREATE USER traceguard WITH PASSWORD 'traceguard';"
psql -U postgres -c "CREATE DATABASE traceguard OWNER traceguard;"
.venv/bin/uvicorn app.main:app --reload
```

**Option B - SQLite fallback.** No database server is needed:

```bash
DATABASE_URL=sqlite:///./traceguard.db .venv/bin/uvicorn app.main:app --reload
```

Create the tables and load demo data for a manual start (use the same
`DATABASE_URL` for both commands):

```bash
# SQLite example
DATABASE_URL=sqlite:///./traceguard.db .venv/bin/python -m app.seed --reset

# PostgreSQL example (DATABASE_URL is optional because it is the default)
.venv/bin/python -m app.seed --reset
```

The API starts on <http://localhost:8000>. This is how the Milestone 1 smoke
test was run in an environment without Docker: uvicorn with SQLite, then real
HTTP calls with curl.

## Demo data and demo login

There is **no login in Milestone 1** (no API authentication yet), so there are
no credentials. The client opens the anomaly list directly.

The seed creates three demo users and their workstations:

| User  | Department  | Normal work start | Workstation |
|-------|-------------|-------------------|-------------|
| alice | Finance     | 10:00 UTC         | ws-01       |
| bob   | Engineering | 09:00 UTC         | ws-02       |
| carol | HR          | 11:00 UTC         | ws-03       |

It also creates `srv-01` (10.0.0.10) and seven days of normal activity, then
injects four attack-like events: an off-hours login by alice, a rare process
(`mimikatz.exe`) by bob, and two large uploads (carol 850 MB, alice 450 MB).

## API endpoints

| Method | Path                  | Purpose                                  |
|--------|-----------------------|------------------------------------------|
| POST   | `/api/ingest`         | Store one event or a list of events      |
| POST   | `/api/engine/run`     | Rebuild baselines and rescan all events  |
| GET    | `/api/anomalies`      | List anomalies (filters, highest score first) |
| GET    | `/api/anomalies/{id}` | One anomaly with evidence and source event |
| GET    | `/api/health`         | Service health                           |

List filters: `severity`, `entity_type`, `anomaly_type`, `status`, `limit`,
`offset`. Severity values: `low`, `medium`, `high`, `critical`.

### Ingest one event

```bash
curl -X POST http://localhost:8000/api/ingest \
  -H 'Content-Type: application/json' \
  -d '{
    "event_type": "login",
    "timestamp": "2026-12-09T10:05:00Z",
    "user": "alice",
    "asset": {"hostname": "ws-01", "ip": "10.0.0.5"},
    "source": "manual-test"
  }'
```

A list of events works with the same endpoint: put an array in the body.
After ingest, run the engine to score the new events:

```bash
curl -X POST http://localhost:8000/api/engine/run
```

### List anomalies

```bash
curl 'http://localhost:8000/api/anomalies?severity=high&limit=10'
```

### Anomaly detail

```bash
curl http://localhost:8000/api/anomalies/1
```

The detail response contains the anomaly, its `evidence` object (observed
value, baseline, z-score, sample count, related event ids) and the source
`event`.

## How the Behaviour Intelligence scoring works

This section is short enough to use in the project report.

1. **Learn a baseline.** For each entity and metric, the engine stores the
   median and the median absolute deviation (MAD) of past values. Median and
   MAD are robust: a few attack events do not move the baseline much.

   | Entity       | Metric            | Baseline meaning                          |
   |--------------|-------------------|-------------------------------------------|
   | user         | `login_hour`      | normal hour of day for logins             |
   | user         | `events_per_hour` | event count in an active hour             |
   | process      | `runs_per_hour`   | starts of that process in an active hour  |
   | network_flow | `flow_bytes`      | total bytes for a src → dst pair          |

2. **Score the deviation.** The engine computes a robust z-score:

   ```
   z = 0.6745 * (observed - median) / MAD
   ```

   A small floor stops division by zero when the baseline is almost constant.

3. **Apply a rule and set severity.** Milestone 1 rules:

   - **Off-hours login**: the login hour is at least 2 hours from the usual
     hour, and z ≥ 3.
   - **Unusual process execution**: the process is rare (under 2% of at least
     20 process starts), or it runs far more often than its `runs_per_hour`
     baseline (z ≥ 4).
   - **Abnormal data transfer**: the flow is at least 1 MB, at least 4 times
     the pair's median, and z ≥ 3.
   - **Unusual activity volume**: a user-hour has z ≥ 4 and at least 4 events
     over the median.

   The score is a 0–100 value derived from the z-score. Severity is
   `critical` at 80+, `high` at 60+, `medium` at 40+ and `low` below 40.

4. **Save the reason and the evidence.** Every anomaly stores a plain-text
   reason and the numbers behind it. An analyst can repeat the calculation by
   hand from the detail screen.

The engine is a full rescan: it rebuilds baselines from all stored events and
replaces stale findings on each run. This is simple and repeatable. Streaming
or incremental scoring is planned for a later milestone.

## Run the backend tests

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest
```

The tests use SQLite, so they do not need Postgres or Docker. They cover:
ingest and entity creation, network flow storage, baseline storage, all three
main anomaly rules, reason/evidence content, repeat-run idempotency, API
filters, detail responses and 404 handling.

## Run the Flutter client

```bash
cd flutter_client
flutter create --platforms=web .   # adds any platform files that are missing
flutter pub get
flutter run -d chrome --dart-define=API_BASE_URL=http://localhost:8000
```

The base URL defaults to `http://localhost:8000`, so the `--dart-define` flag
is optional for local work. The client has two screens:

1. **Anomaly list**: severity filter chips, pull-to-refresh, a "rescore"
   button, score and reason for each anomaly.
2. **Anomaly detail**: severity, score, full reason, evidence table and the
   source event.

## Configuration

| Variable                 | Default                                                        |
|--------------------------|----------------------------------------------------------------|
| `DATABASE_URL`           | `postgresql+psycopg://traceguard:traceguard@localhost:5432/traceguard` |
| `TRACEGUARD_WINDOW_HOURS`| `24` (display window setting)                                  |

## Limitations and next milestones

- No authentication or authorization yet.
- No blocking, isolation or other response actions. Detection only.
- The engine rescans all events on each run; no incremental or streaming mode.
- Tables are created with `create_all`; migrations come later.
- CORS is open for local development.
- Planned next engines: threat intelligence enrichment, correlation, risk
  scoring and response workflow.
