# TRACEGUARD

TRACEGUARD is a cybersecurity intelligence and threat-investigation platform.
It collects normalized security events, learns what is normal for each entity,
and flags activity that deviates from that normal.

**Milestone 2 of 5: Approval Queue (human-in-the-loop).**
Milestone 1 detects and explains. Milestone 2 adds proposed containment
actions, analyst decisions and an immutable audit trail. Nothing is contained
automatically: an analyst must approve or reject every proposal.

Final-year project by **M. Jaisun Reddy** (UID 111724016032) and
**V. Murari** (UID 111724016044).

## What the project includes (Milestones 1 and 2)

- Event ingest API that accepts one event or a list of normalized JSON events.
- PostgreSQL storage for assets, users, network flows, security events,
  learned baselines and anomalies.
- Behaviour Intelligence engine for three entity types: user, process and
  network flow.
- Anomaly API with the score, the reason and the evidence behind each flag.
- Rule-based proposal generator: every flagged anomaly gets one or more
  pending containment actions (no LLM, no external call).
- Approval API with list, detail, approve, reject, bulk approve and an
  immutable audit trail.
- Flutter client with an anomaly list, an anomaly detail screen, an approval
  queue and a proposal audit trail view.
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
│   │   │   ├── behaviour.py  detection rules and engine run
│   │   │   └── proposals.py  rule-based containment proposal generator
│   │   └── api/
│   │       ├── anomalies.py  GET /api/anomalies and detail endpoint
│   │       └── proposals.py  approval queue, decisions and audit trail
│   └── tests/                35 pytest tests (ingest, engine, API, approvals)
└── flutter_client/
    ├── pubspec.yaml
    ├── web/index.html
    └── lib/
        ├── main.dart
        ├── api_client.dart   HTTP client for the API
        ├── models.dart
        ├── ui.dart
        └── screens/
            ├── home_shell.dart            anomaly and approval tabs
            ├── anomaly_list_screen.dart
            ├── anomaly_detail_screen.dart
            ├── approval_queue_screen.dart
            └── proposal_detail_screen.dart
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

There is **no login yet** (no API authentication), so there are no
credentials. The client opens the anomaly list directly. Decide on a proposal
with the approval queue; the API takes the analyst name from the `X-Analyst`
header. The Flutter client sends `analyst` as its label.

The seed creates three demo users and their workstations:

| User  | Department  | Normal work start | Workstation |
|-------|-------------|-------------------|-------------|
| alice | Finance     | 10:00 UTC         | ws-01       |
| bob   | Engineering | 09:00 UTC         | ws-02       |
| carol | HR          | 11:00 UTC         | ws-03       |

It also creates `srv-01` (10.0.0.10) and seven days of normal activity, then
injects four attack-like events: an off-hours login by alice, a rare process
(`mimikatz.exe`) by bob, and two large uploads (carol 850 MB, alice 450 MB).
The seed runs the engine, so the four anomalies and their pending proposals
exist after the first start.

## API endpoints

| Method | Path                              | Purpose                                    |
|--------|-----------------------------------|--------------------------------------------|
| POST   | `/api/ingest`                     | Store one event or a list of events        |
| POST   | `/api/engine/run`                 | Rebuild baselines, rescan events and sync proposals |
| GET    | `/api/anomalies`                  | List anomalies (filters, highest score first) |
| GET    | `/api/anomalies/{id}`             | One anomaly with evidence and source event |
| GET    | `/api/proposals`                  | List proposals (default: pending queue)    |
| GET    | `/api/proposals/{id}`             | One proposal with its audit trail          |
| GET    | `/api/proposals/{id}/audit`       | Audit trail of one proposal                |
| POST   | `/api/proposals/{id}/approve`     | Approve one pending proposal               |
| POST   | `/api/proposals/{id}/reject`      | Reject one pending proposal (note required) |
| POST   | `/api/proposals/bulk-approve`     | Approve several pending proposals atomically |
| GET    | `/api/audit/recent`               | Recent activity across all proposals       |
| GET    | `/api/health`                     | Service health                             |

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

## The approval flow

**There is no authentication yet.** The analyst identity is a plain request
header, `X-Analyst`. It defaults to `analyst` if the header is missing. The
header is only a label: any client can send any value. Real authentication
comes in a later milestone. Do not treat the header as a security control.

The flow is:

1. **The engine proposes.** At the end of every engine run, a fixed rule set
   reads each anomaly and creates pending proposals. Examples:

   | Anomaly type                | Proposed actions                         |
   |-----------------------------|------------------------------------------|
   | `off_hours_login`           | disable user; password reset if critical |
   | `unusual_process_execution` | kill process; isolate host               |
   | `abnormal_data_transfer`    | block destination; isolate source host   |
   | `unusual_activity_volume`   | suspend user pending review              |

2. **The analyst decides.** A pending proposal can be approved or rejected.
   A rejection needs a note. The decision records the actor and the time.
3. **The audit trail grows.** Every state change appends one immutable row:
   proposal id, from status, to status, actor, note and timestamp. Creation
   writes the first row (`new -> pending`, actor `engine`).
4. **Nothing is executed.** Approving records intent. A later milestone will
   carry out approved actions and move them to `executed`.

A proposal can be decided only once. The decision uses a conditional database
update (`WHERE status = 'pending'`), so two analysts who click at the same time
cannot both win. The second request gets HTTP **409** with a clear message,
and no extra audit row is written. Bulk approve is all-or-nothing: if any id is
missing or already decided, no proposal changes.

Rescanning is safe. A repeat engine run finds existing proposals by a stable
dedupe key, so it does not duplicate them and does not reset a decision. If a
rescan removes an anomaly, its proposals and audit rows are removed with it.

### Approve a proposal with curl

```bash
# 1. See the pending queue
curl 'http://localhost:8000/api/proposals?status=pending'

# 2. Approve proposal 1 as analyst "jaisun"
curl -X POST http://localhost:8000/api/proposals/1/approve \
  -H 'Content-Type: application/json' \
  -H 'X-Analyst: jaisun' \
  -d '{"note": "Confirmed with the user."}'

# 3. Check the audit trail
curl http://localhost:8000/api/proposals/1/audit
curl 'http://localhost:8000/api/audit/recent?limit=20'
```

Reject needs a note:

```bash
curl -X POST http://localhost:8000/api/proposals/2/reject \
  -H 'Content-Type: application/json' \
  -H 'X-Analyst: murari' \
  -d '{"note": "Known test account. No action needed."}'
```

Bulk approve:

```bash
curl -X POST http://localhost:8000/api/proposals/bulk-approve \
  -H 'Content-Type: application/json' \
  -H 'X-Analyst: jaisun' \
  -d '{"proposal_ids": [1, 2, 3], "note": "Approved as a batch."}'
```

Proposal list filters: `status` (`pending`, `approved`, `rejected`, `executed`
or `all`; default `pending`), `anomaly_id`, `limit` and `offset`.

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
filters, detail responses and 404 handling. The approval tests cover the
proposal rules, proposal creation by the engine, repeat-run safety, approve,
reject (note required), a second decision returning 409, atomic bulk approve
and the audit rows written for creation and each decision.

## Run the Flutter client

```bash
cd flutter_client
flutter create --platforms=web .   # adds any platform files that are missing
flutter pub get
flutter run -d chrome --dart-define=API_BASE_URL=http://localhost:8000
```

The base URL defaults to `http://localhost:8000`, so the `--dart-define` flag
is optional for local work. The client has two tabs and four screens:

1. **Anomaly list** (tab): severity filter chips, pull-to-refresh, a "rescore"
   button, score and reason for each anomaly.
2. **Anomaly detail**: severity, score, full reason, evidence table and the
   source event.
3. **Approval queue** (tab): pending proposals with risk, target, description
   and the anomaly it came from. Each card has **Approve** and **Reject**.
   Reject asks for a note. A refused or stale decision shows the API message.
4. **Proposal detail**: the action, the decision state and the audit trail.

There is no login screen. The client sends the label `analyst` in the
`X-Analyst` header on decisions.

## Configuration

| Variable                 | Default                                                        |
|--------------------------|----------------------------------------------------------------|
| `DATABASE_URL`           | `postgresql+psycopg://traceguard:traceguard@localhost:5432/traceguard` |
| `TRACEGUARD_WINDOW_HOURS`| `24` (display window setting)                                  |

## Limitations and next milestones

- No authentication or authorization yet. `X-Analyst` is an unverified label.
- Approved proposals are not executed yet. The `executed` status exists for the
  next milestone, which will carry out approved actions.
- No blocking, isolation or other automatic response. An analyst must decide.
- The engine rescans all events on each run; no incremental or streaming mode.
- Tables are created with `create_all`; migrations come later.
- CORS is open for local development.
- Planned next engines: threat intelligence enrichment, correlation, risk
  scoring and response workflow.
