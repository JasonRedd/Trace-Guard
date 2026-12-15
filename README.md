# TRACEGUARD

TRACEGUARD is a cybersecurity intelligence and threat-investigation platform.
It collects normalized security events, learns what is normal for each entity,
and flags activity that deviates from that normal.

**Milestone 6: real accounts, organisations and tenant isolation.**
Milestone 1 detects and explains. Milestone 2 adds proposed containment
actions, analyst decisions and an immutable audit trail. Milestone 3 learns
the normal relationships of each entity and flags relationships it has never
seen before. Milestone 4 links the findings into ordered attack paths and maps
each step to a MITRE ATT&CK technique. Milestone 5 runs an approved action
through a simulated executor, writes every run to an immutable audit log, and
builds one incident report. Milestone 6 turns the demo into a real product:
an organisation signs up, invites users with roles, signs in with a hashed
password and a revocable session, sends events with an ingest API key, and
sees only its own data. The schema is managed by Alembic migrations on
PostgreSQL. The executor is simulated: it changes no real host, account or
firewall.

Final-year project by **M. Jaisun Reddy** (UID 111724016032) and
**V. Murari** (UID 111724016044).

## What the project includes (Milestones 1 to 7)

- Event ingest API that accepts one event or a list of normalized JSON events.
- PostgreSQL storage for assets, users, network flows, security events,
  learned baselines and anomalies.
- Behaviour Intelligence engine for three entity types: user, process and
  network flow.
- Anomaly API with the score, the reason and the evidence behind each flag.
- Footprint Intelligence: learned relationship edges per entity (logins,
  destinations, processes) and findings for new edges.
- Attack Path Intelligence: findings linked into time-ordered paths, each
  step mapped to a MITRE ATT&CK technique, with one containment proposal per
  path.
- Rule-based proposal generator: every flagged anomaly gets one or more
  pending containment actions (no LLM, no external call).
- Approval API with list, detail, approve, reject, bulk approve and an
  immutable audit trail.
- Action execution: an approved proposal runs once through a simulated
  executor, with a dry-run mode that is on by default.
- Execution audit trail: every attempt writes append-only rows with the
  proposal, action, target, approver, mode, result, message and time.
- Incident report as JSON and as a plain Markdown document, built from the
  current data.
- Flutter client with an anomaly list, an anomaly detail screen, an approval
  queue with execution state, a proposal audit trail view, a footprint
  screen, an attack path timeline and a report screen.
- Accounts: organisations, users, roles (owner, admin, analyst, viewer),
  hashed passwords, revocable sessions, one-time invite codes, ingest API
  keys and a login lockout.
- Tenant isolation: every data route and every table row belongs to one
  organisation. Another organisation's object returns 404.
- Alembic migrations for PostgreSQL (SQLite is kept for the test suite only).
- Demo seed that creates one demo organisation, one demo owner (password
  printed once) and the same rich demo data inside that organisation.
- Collector agent (`agent/`, Python 3 standard library only) for Windows and
  Linux. It reads local log sources, maps each record to the normalized
  event, and sends batches to `POST /api/ingest` with `X-API-Key`. A per-source
  checkpoint stops a restart from resending old lines. A local spool keeps
  events while the API is down.
- Parsers, one module each: Linux `auth.log` / `secure` (SSH accepted and
  failed login, invalid user, sudo), Windows Security log (4624, 4625, 4648,
  4688 via `wevtutil`), generic JSON lines and generic CSV.
- Agent heartbeat: the key records last seen time, agent host name, agent
  version and the number of events received. Unknown or revoked keys get 401.
- Flutter **Data sources** screen (admins and owners): create a key (shown
  once), show and copy the Linux and Windows setup commands, revoke a key,
  and see last seen and events received.

## Folder layout

```
.
├── docker-compose.yml        Postgres + API (one command)
├── .env.example              every setting with example values, no real secrets
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── pytest.ini
│   ├── alembic.ini           Alembic settings (the URL comes from DATABASE_URL)
│   ├── migrations/           schema migrations (0001 initial schema, 0002 agent heartbeat)
│   ├── app/
│   │   ├── main.py           FastAPI app, health and engine-run endpoint (no startup data)
│   │   ├── config.py         settings from environment variables
│   │   ├── database.py       SQLAlchemy engine and session
│   │   ├── models.py         organisations, users, sessions, keys, and all security data
│   │   ├── schemas.py        normalized event contract and API responses
│   │   ├── security.py       bcrypt hashing, token hashing, password rules
│   │   ├── auth.py           session check, role rules, lockout, ingest key check
│   │   ├── ingest.py         POST /api/ingest (X-API-Key) and entity upsert
│   │   ├── execution.py      executor interface, simulated executor, run-once guard
│   │   ├── reports.py        incident report JSON and its Markdown version
│   │   ├── seed.py           demo org, demo owner and demo data (python -m app.seed)
│   │   ├── engine/
│   │   │   ├── baseline.py   learns median/MAD per entity and metric
│   │   │   ├── scoring.py    robust z-score, severity, helpers
│   │   │   ├── behaviour.py  detection rules and engine run
│   │   │   ├── footprint.py  Footprint Intelligence: edges and new-edge findings
│   │   │   ├── attack_paths.py Attack Path Intelligence: link, rebuild, propose
│   │   │   ├── techniques.py  fixed anomaly type to MITRE ATT&CK table
│   │   │   ├── candidates.py shared anomaly candidate used by both engines
│   │   │   └── proposals.py  rule-based containment proposal generator
│   │   └── api/
│   │       ├── auth.py       register, login, logout, me, refresh, accept-invite
│   │       ├── users.py      list, invite, change and deactivate users
│   │       ├── orgs.py       read, rename, change plan, delete the organisation
│   │       ├── ingest_keys.py list, create and revoke ingest API keys
│   │       ├── anomalies.py  GET /api/anomalies and detail endpoint
│   │       ├── footprints.py footprint summary and detail endpoints
│   │       ├── attack_paths.py attack path list and detail endpoints
│   │       ├── executions.py execution, execution state and recent executions
│   │       ├── reports.py    incident report, JSON and Markdown
│   │       └── proposals.py  approval queue, decisions and audit trail
│   └── tests/                pytest tests (ingest, engine, API, approvals, footprint, paths, execution, report, auth, roles, isolation, agent ingest)
├── agent/                    collector agent (Python 3.10+, standard library only)
│   ├── run_agent.py          start the agent: python run_agent.py --config agent.json
│   ├── config.example.json   config example: URL, key, sources, batch size, poll interval
│   ├── README.md             short agent setup notes
│   ├── traceguard_agent/
│   │   ├── cli.py            arguments, logging, exit codes
│   │   ├── config.py         config file load and checks
│   │   ├── normalize.py      NormalizedEvent and the API payload shape
│   │   ├── checkpoint.py     per-source cursor file, new lines of a log file
│   │   ├── buffer.py         local spool of events not sent yet
│   │   ├── client.py         HTTP client (urllib): send events, heartbeat
│   │   ├── runner.py         poll loop: collect, spool, flush, heartbeat
│   │   └── parsers/
│   │       ├── linux_auth.py       auth.log / secure (SSH, invalid user, sudo)
│   │       ├── windows_security.py Security log XML (4624, 4625, 4648, 4688)
│   │       ├── generic.py          shared mapping for flat records
│   │       ├── generic_json.py     one JSON object per line
│   │       └── generic_csv.py      CSV with a header row
│   └── tests/                28 pytest tests (parsers, batching, checkpoint, spool, config)
└── flutter_client/
    ├── pubspec.yaml
    ├── web/index.html
    └── lib/
        ├── main.dart
        ├── api_client.dart   HTTP client for the API (Bearer token on every call)
        ├── session_store.dart secure token storage (flutter_secure_storage)
        ├── models.dart
        ├── ui.dart
        └── screens/
            ├── welcome_screen.dart        welcome: sign in, register, invite code
            ├── login_screen.dart
            ├── register_screen.dart       create an organisation and its owner
            ├── accept_invite_screen.dart  set a password from an invite code
            ├── team_screen.dart           list, invite and deactivate users
            ├── data_sources_screen.dart   ingest keys, setup commands, revoke, last seen
            ├── home_shell.dart            account bar, five tabs, Team, Data sources, Sign out
            ├── anomaly_list_screen.dart
            ├── anomaly_detail_screen.dart
            ├── approval_queue_screen.dart
            ├── proposal_detail_screen.dart
            ├── footprint_list_screen.dart
            ├── footprint_detail_screen.dart
            ├── attack_path_list_screen.dart
            ├── attack_path_detail_screen.dart
            └── report_screen.dart        incident report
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

The API container runs `alembic upgrade head` and then starts uvicorn. The
server never creates tables and never loads data on startup.

Create the demo organisation and its owner (one time, or with `--reset` to
start again). The command prints the demo owner's email and a generated
password **once**:

```bash
docker compose exec api python -m app.seed
```

Check the API (public routes):

```bash
curl http://localhost:8000/api/health
```

A data route now needs a session token. Sign in and read the queue:

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "owner@demo.traceguard.local", "password": "<printed password>"}' \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["token"])')

curl http://localhost:8000/api/auth/me -H "Authorization: Bearer $TOKEN"
curl http://localhost:8000/api/anomalies -H "Authorization: Bearer $TOKEN"
```

Interactive API docs: <http://localhost:8000/docs>

Load demo data again at any time (deletes every organisation's rows):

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

**Option A - local PostgreSQL (the real database).** Create the database and
user once, then create the schema with one command and add the demo data:

```bash
psql -U postgres -c "CREATE USER traceguard WITH PASSWORD 'traceguard';"
psql -U postgres -c "CREATE DATABASE traceguard OWNER traceguard;"
.venv/bin/alembic upgrade head          # one command: schema up to date
.venv/bin/python -m app.seed            # demo org + owner (password printed once)
.venv/bin/uvicorn app.main:app --reload
```

**Option B - SQLite quick start.** No database server is needed. Use the same
`DATABASE_URL` for Alembic, the seed and uvicorn:

```bash
export DATABASE_URL=sqlite:///./traceguard.db
.venv/bin/alembic upgrade head
.venv/bin/python -m app.seed
.venv/bin/uvicorn app.main:app --reload
```

To change the schema later, edit the models and add a migration:

```bash
.venv/bin/alembic revision --autogenerate -m "describe the change"
.venv/bin/alembic upgrade head
```

The API starts on <http://localhost:8000>. Copy `.env.example` to `.env` to
see every setting. `docker compose up --build` also works on a fresh checkout
and runs the migration for you.

## Demo data and demo login

`python -m app.seed` creates one demo organisation and one demo owner:

| Item | Value |
|------|-------|
| Organisation | `TRACEGUARD Demo` (slug `demo`, plan `free`) |
| Owner email | `owner@demo.traceguard.local` (change with `DEMO_OWNER_EMAIL`) |
| Owner role | `owner` |
| Owner password | generated, printed **once** when the owner is created |

Copy the printed password when you run the seed. It is stored only as a bcrypt
hash, so it cannot be shown again. Set `DEMO_OWNER_PASSWORD` before the seed
if you want to choose it (it must still follow the password rules). If the
owner already exists, the seed keeps the existing password and prints
"unchanged". The seed never runs when the server starts.

In the Flutter client, open the app, choose **Sign in**, and enter the email
and password. To make more accounts, use **Team → Add user** as an owner or
admin: you get a one-time invite code to share. The new user chooses
**I have an invite code** on the welcome screen and sets a password.

The demo organisation also contains three activity users (these are event-log
identities, not sign-in accounts) and their workstations:

| User  | Department  | Normal work start | Workstation |
|-------|-------------|-------------------|-------------|
| alice | Finance     | 10:00 UTC         | ws-01       |
| bob   | Engineering | 09:00 UTC         | ws-02       |
| carol | HR          | 11:00 UTC         | ws-03       |

It also creates `srv-01` (10.0.0.10) and seven days of normal activity, then
injects five attack-like events: an off-hours login by alice, a rare process
(`mimikatz.exe`) by bob, two large uploads (carol 850 MB, alice 450 MB), and
a 620 MB upload by bob to a destination he never used before. The seed runs
the engine, so the anomalies, footprint findings, attack paths and their
pending proposals exist after the first start.

## Accounts, organisations and roles

Every row of security data belongs to exactly one organisation. A request
carries a session token (`Authorization: Bearer <token>`), which identifies
the user and their organisation. The server filters every query by that
organisation. A request for another organisation's object gets **404**, not
403, so ids do not leak.

### Sign-up and sign-in

1. `POST /api/auth/register` creates an organisation and its first owner in
   one step and returns a session token. The new user is the `owner`.
2. `POST /api/auth/login` takes `email` and `password` and returns a new
   session token. The email is not case sensitive. If one email exists in
   more than one organisation, add the `org` field (the organisation slug).
3. `POST /api/auth/logout` revokes the current session at once.
4. `GET /api/auth/me` returns the user, the organisation, the role and the
   list of permissions.
5. `POST /api/auth/refresh` replaces the current token with a new one and
   revokes the old one.

### Passwords and sessions

- Passwords are hashed with **bcrypt** (cost 12, random salt). Plain passwords
  are never stored, returned or logged.
- Password rules: at least **10 characters**, at most 72 bytes, not one
  repeated character, and not on the common-password deny list (for example
  `password123`, `qwertyuiop`, `letmein123`, `Password123` with a digit or
  symbol added). The API answers 400 with the reason.
- Session tokens are random (32 bytes, URL-safe). The database stores only
  the SHA-256 hash of a token. A copy of the database does not give a working
  sign-in.
- A session ends after **12 hours idle** (`SESSION_IDLE_HOURS`) or **7 days**
  in total (`SESSION_MAX_HOURS`), whichever comes first. Activity slides the
  idle end forward, up to the fixed session end.
- The token is returned in the JSON body and sent as a Bearer header. The
  Flutter client keeps it in `flutter_secure_storage` (Android keystore on a
  device, encrypted storage on the web). No cookies are used, so there is no
  cross-site request risk.
- **Lockout:** 5 failed sign-ins for one email or from one IP inside 15
  minutes (`LOGIN_MAX_FAILURES`, `LOGIN_ATTEMPT_WINDOW_MINUTES`) lock that
  email and that IP for 15 minutes (`LOGIN_LOCKOUT_MINUTES`). The response is
  **429** with a clear message and a `Retry-After` header. A successful
  sign-in clears earlier failures.

### Roles

The role is stored on the user and enforced on the server for every route.
A role that is too low gets **403** with a message that names the action and
the roles that may do it.

| Action | viewer | analyst | admin | owner |
|--------|:------:|:------:|:-----:|:-----:|
| Read anomalies, proposals, footprints, paths, executions, report | yes | yes | yes | yes |
| Approve, reject, bulk approve, run an action, run the engine | no | yes | yes | yes |
| List users, invite a user, change a role or active flag, deactivate a user | no | no | yes | yes |
| List, create and revoke ingest API keys | no | no | yes | yes |
| Rename the organisation, change the plan, delete the organisation | no | no | no | yes |

Extra rules: only an owner can change an owner account or give the owner
role. Nobody can deactivate or demote themselves. An organisation always
keeps at least one active owner. Deactivating a user revokes all of that
user's sessions at once.

### Invites (no email service)

1. An admin or owner calls `POST /api/users` with `email`, `full_name` and
   `role`. The user is created **inactive** with no password.
2. The response contains `invite_token` and `invite_path`
   (`/accept-invite?token=...`). The token is shown once and stored only as a
   hash. It expires after `INVITE_EXPIRE_HOURS` (72 hours by default).
3. The admin shares the code. The new user calls
   `POST /api/auth/accept-invite` with `token` and `password` (in the Flutter
   client: **I have an invite code** on the welcome screen). The user becomes
   active, the code stops working, and a session is returned.

### Ingest with an API key

`POST /api/ingest` is **not** a session route. A collector sends an ingest
key in the `X-API-Key` header. Admins and owners create keys with
`POST /api/ingest-keys` (the full key is shown once, as `tg_...`; only its
hash and a short prefix are stored) and revoke them with
`DELETE /api/ingest-keys/{id}`. Every event, asset, activity user and flow
created by the call is stamped with the key's organisation.

A key row also shows `last_seen_at`, `agent_hostname`, `agent_version` and
`events_received`. Ingest and the agent heartbeat update these counters. A
missing, unknown or revoked key gets **401** on both routes, and a key of an
inactive organisation gets **401** too. A key can only write to its own
organisation; it cannot name another organisation in the body.

### Tenant isolation

The test suite registers two organisations and proves that organisation B
cannot list, open, approve, reject, execute, report on, manage or ingest into
organisation A's data: list endpoints show only own rows, object ids from the
other organisation return **404**, and the incident report counts only own
rows.

## API endpoints

Public routes are only `GET /`, `GET /api/health`, `POST /api/auth/register`,
`POST /api/auth/login` and `POST /api/auth/accept-invite`. `POST /api/ingest`
needs an ingest API key. Every other route needs a session token and only
touches the caller's organisation.

| Method | Path                              | Purpose                                    |
|--------|-----------------------------------|--------------------------------------------|
| POST   | `/api/auth/register`              | Create an organisation and its owner (public) |
| POST   | `/api/auth/login`                 | Email + password -> session token (public) |
| POST   | `/api/auth/logout`                | Revoke the current session                 |
| GET    | `/api/auth/me`                    | Current user, organisation, permissions    |
| POST   | `/api/auth/refresh`               | Replace the current token                  |
| POST   | `/api/auth/accept-invite`         | Set a password from an invite code (public) |
| GET    | `/api/users`                      | List users of the organisation (admin)     |
| POST   | `/api/users`                      | Create a user and return a one-time invite (admin) |
| PATCH  | `/api/users/{id}`                 | Change role, name or active flag (admin)   |
| POST   | `/api/users/{id}/deactivate`      | Deactivate a user and revoke sessions (admin) |
| GET    | `/api/ingest-keys`                | List ingest keys (admin)                   |
| POST   | `/api/ingest-keys`                | Create an ingest key; key shown once (admin) |
| DELETE | `/api/ingest-keys/{id}`           | Revoke an ingest key (admin)               |
| GET    | `/api/org`                        | The caller's organisation                  |
| PATCH  | `/api/org`                        | Rename or change plan (owner)              |
| DELETE | `/api/org`                        | Delete the organisation and all its data (owner) |
| POST   | `/api/ingest`                     | Store one event or a list (X-API-Key)      |
| POST   | `/api/ingest/heartbeat`           | Agent heartbeat: host, version, pending (X-API-Key) |
| POST   | `/api/engine/run`                 | Rebuild baselines, rescan events and sync proposals (analyst) |
| GET    | `/api/anomalies`                  | List anomalies (filters, highest score first) |
| GET    | `/api/anomalies/{id}`             | One anomaly with evidence and source event |
| GET    | `/api/footprints`                 | Entities with known and new edge counts    |
| GET    | `/api/footprints/{entity_key}`    | One footprint: known edges against new edges |
| GET    | `/api/attack-paths`               | Linked attack paths, highest risk first |
| GET    | `/api/attack-paths/{id}`          | One path with its ordered steps and techniques |
| POST   | `/api/proposals/{id}/execute`     | Run one approved proposal exactly once |
| GET    | `/api/proposals/{id}/execution`   | Execution state and audit rows of one proposal |
| GET    | `/api/executions`                 | Recent executions, newest first (`limit`) |
| GET    | `/api/reports/incident`           | One JSON incident report from the current data |
| GET    | `/api/reports/incident.md`        | The same report as a Markdown document |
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

### Get a session token

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "owner@demo.traceguard.local", "password": "<printed password>"}' \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["token"])')
AUTH="Authorization: Bearer $TOKEN"
```

### Ingest one event

Ingest uses an ingest API key, not a session:

```bash
KEY=$(curl -s -X POST http://localhost:8000/api/ingest-keys \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"name": "manual-test"}' \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["api_key"])')

curl -X POST http://localhost:8000/api/ingest \
  -H "X-API-Key: $KEY" \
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
After ingest, run the engine to score the new events (analyst role or higher):

```bash
curl -X POST http://localhost:8000/api/engine/run -H "$AUTH"
```

### List anomalies

```bash
curl 'http://localhost:8000/api/anomalies?severity=high&limit=10' -H "$AUTH"
```

### Anomaly detail

```bash
curl http://localhost:8000/api/anomalies/1 -H "$AUTH"
```

The detail response contains the anomaly, its `evidence` object (observed
value, baseline, z-score, sample count, related event ids) and the source
`event`.

## The approval flow

Decisions need the `analyst` role or higher and a valid session. The actor
recorded on a decision and on every audit row is the email address of the
signed-in user. A viewer gets 403.

The flow is:

1. **The engine proposes.** At the end of every engine run, a fixed rule set
   reads each anomaly and creates pending proposals. Examples:

   | Anomaly type                | Proposed actions                         |
   |-----------------------------|------------------------------------------|
   | `off_hours_login`           | disable user; password reset if critical |
   | `unusual_process_execution` | kill process; isolate host               |
   | `abnormal_data_transfer`    | block destination; isolate source host   |
   | `unusual_activity_volume`   | suspend user pending review              |
   | `new_destination`           | block destination; isolate host if high or critical |
   | `new_process_on_host`       | stop and block the new process           |
   | `new_login_pair`            | investigate the pair; suspend user if not low |

2. **The analyst decides.** A pending proposal can be approved or rejected.
   A rejection needs a note. The decision records the actor and the time.
3. **The audit trail grows.** Every state change appends one immutable row:
   proposal id, from status, to status, actor, note and timestamp. Creation
   writes the first row (`new -> pending`, actor `engine`).
4. **Execution is a separate step.** Approving records the decision only. An
   approved proposal then gets a **Run action** button (or
   `POST /api/proposals/{id}/execute`). See the next section.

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
# 0. Sign in once (see "Get a session token" above)
AUTH="Authorization: Bearer $TOKEN"

# 1. See the pending queue
curl 'http://localhost:8000/api/proposals?status=pending' -H "$AUTH"

# 2. Approve proposal 1
curl -X POST http://localhost:8000/api/proposals/1/approve \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"note": "Confirmed with the user."}'

# 3. Check the audit trail
curl http://localhost:8000/api/proposals/1/audit -H "$AUTH"
curl 'http://localhost:8000/api/audit/recent?limit=20' -H "$AUTH"
```

Reject needs a note:

```bash
curl -X POST http://localhost:8000/api/proposals/2/reject \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"note": "Known test account. No action needed."}'
```

Bulk approve:

```bash
curl -X POST http://localhost:8000/api/proposals/bulk-approve \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"proposal_ids": [1, 2, 3], "note": "Approved as a batch."}'
```

Proposal list filters: `status` (`pending`, `approved`, `rejected`, `executed`
or `all`; default `pending`), `anomaly_id`, `limit` and `offset`.

## How action execution works

Milestone 5 adds one explicit step after approval. The engine and the approval
call still never run anything: an analyst approves, then asks to run the
action, so the analyst sees the decision and the result separately.

### Why the executor is simulated

TRACEGUARD is a teaching project. It has no agent on a real host, no directory
credentials and no firewall access. A real executor would therefore either do
nothing or cause damage. The project keeps a very small interface:

```python
class ActionExecutor:
    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult: ...
```

`SimulatedExecutor` is the only implementation. It returns a clear result for
each action type and changes nothing outside the database:

| Action type | Simulated result |
| --- | --- |
| `isolate_host` | The host is cut from the network, sessions dropped |
| `disable_user` | The account is disabled, tokens and sessions revoked |
| `block_destination` | A deny rule is added on the egress firewall |
| `kill_process` | The process is stopped on the affected host |
| `force_password_reset` | The password expires and must change at next logon |
| `investigate_entity` | A review task is opened for the entity |

Each result has `success`, a short `message` and `details` (the steps the real
action would take, and `changed_real_system: false`). An unknown action type
raises an error, which becomes a failed execution.

### Dry-run mode

The setting is `EXECUTION_DRY_RUN`. It defaults to `true`.

| Value | Behaviour |
| --- | --- |
| `true` (default) | Dry run: the row and the message say what would happen |
| `false` | Simulated run, recorded as an action the analyst asked to carry out |

No value makes TRACEGUARD reach a real system. A request can also pass
`{"dry_run": true}` or `{"dry_run": false}` to choose the mode for that run.
The README and the report always state which mode was used.

### One run per proposal

The guard has two parts:

1. `action_executions.proposal_id` is **unique**, so the database allows one
   execution row per proposal.
2. The row is written with status `running` before the executor is called, and
   then updated to `succeeded` or `failed`.

A second `POST /execute` finds the stored row, returns it with
`already_executed: true`, and does not call the executor again. The proposal
also caches the state (`execution_status`, `execution_message`,
`execution_dry_run`, `execution_at`) so the queue can show it.

A successful run moves the proposal from `approved` to `executed` and appends
one more row to the proposal audit trail (`approved -> executed`).

### When execution fails

If the executor raises an error, the API:

1. finishes the stored row with status `failed`, the error text and the time;
2. writes the matching `failed` audit row;
3. sets `execution_status = failed` on the proposal and **keeps its status at
   `approved`** - a failed action is never marked as done;
4. returns HTTP **500** with a clear message.

A retry returns the stored failure instead of running the action again. The
analyst can read the failure, fix the cause and decide what to do next.

### Execution audit trail

`execution_audit` is append-only. Each attempt writes two rows: `started` and
`succeeded` or `failed`. A row holds the proposal id, action type, target, the
analyst who approved, the analyst who ran it, the dry-run flag, the result,
the message and the time. No API path updates or deletes these rows.

### Approve and execute in one call (off by default)

`POST /api/proposals/{id}/approve` accepts `{"execute": true}`. It then
approves the proposal and runs it in the same request, and returns the
proposal with its execution state. The flag is off by default, so a plain
approve still runs nothing. The two-step flow is the normal one.

## The incident report

`GET /api/reports/incident` builds one report from the current data. It writes
nothing. The report has:

- a short summary of the incident, and the time range of the stored events;
- the count and list of anomalies by type and by severity;
- every attack path with its steps, technique ids and times;
- every proposal with its decision, the deciding analyst and the time;
- every execution with its mode, result and message;
- the whole audit trail in time order (proposal decisions and executions).

Every query has a total order (time, then id), and the counts come from the
same rows that are listed. The same data therefore gives the same counts and
the same order; only `generated_at` changes.

`GET /api/reports/incident.md` returns the same report as a plain Markdown
document: headings, tables and bullet lists, no external service and no PDF
library.

### One curl flow: sign in, approve, execute, read the result, read the report

```bash
# 0. Sign in and keep the token (use the password the seed printed once)
TOKEN=$(curl -s -X POST http://localhost:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "owner@demo.traceguard.local", "password": "<printed password>"}' \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["token"])')
AUTH="Authorization: Bearer $TOKEN"

# 1. Approve proposal 1 (this does not run it)
curl -X POST http://localhost:8000/api/proposals/1/approve \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"note": "Confirmed with the user."}'

# 2. Run the approved action (dry run by default)
curl -X POST http://localhost:8000/api/proposals/1/execute -H "$AUTH"

# 3. Read the stored result and its audit rows
curl http://localhost:8000/api/proposals/1/execution -H "$AUTH"
curl 'http://localhost:8000/api/executions?limit=10' -H "$AUTH"

# 4. Read the incident report, JSON or Markdown
curl http://localhost:8000/api/reports/incident -H "$AUTH"
curl http://localhost:8000/api/reports/incident.md -H "$AUTH"
```

A second call to step 2 returns the same stored result with
`"already_executed": true`. An execute call on a pending or rejected proposal
returns **409**.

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

## How Footprint Intelligence works

A **footprint** is the set of normal relationships for one entity, learned
from the events that are already stored. Three edge kinds are used:

| Edge kind             | Entity | Target                 | Data stored                 |
|-----------------------|--------|------------------------|-----------------------------|
| `login_to_host`       | user   | hostname               | first seen, last seen, count |
| `host_to_destination` | host   | `ip:port`              | first seen, last seen, count, total bytes, port |
| `host_to_process`     | host   | process name           | first seen, last seen, count |

Each edge is keyed by the entity, the edge kind and the target. Destination
edges come from network flows, because only the flow row keeps the port.
Login and process edges come from the security events.

**The threshold rule.** The events are sorted by time and split: the first
70% of them (`LEARNING_FRACTION = 0.7`) is the learning window, the rest is
the detection window. An edge is **known** when it appears at least **3**
times (`KNOWN_EDGE_MIN_OBSERVATIONS`) in the learning window. An edge below
that count that also appears in the detection window is **new**. Both values
are constants in `backend/app/engine/footprint.py`.

**What is raised.** One finding per new edge, never one per event:

| Anomaly type         | Meaning                                   | Score and risk |
|----------------------|-------------------------------------------|----------------|
| `new_destination`    | Host talks to a new `ip:port`             | 55 to 95. A new destination above 10 MB is `critical`; smaller ones are `medium` or `high`. |
| `new_process_on_host`| Host starts a process it never started    | 50, `medium` |
| `new_login_pair`     | User logs in to a host for the first time | 30, `low`; 55, `medium`, when the user or host has another new-edge finding |

The findings are rows in the existing `anomalies` table, so the anomaly list,
the detail endpoint, the proposal generator and the approval queue work with
no changes. The proposal rules for the new types are in the table above.

Footprint edges are stored in the `footprint_edges` table and rebuilt on each
engine run, like baselines. A finding uses a stable dedupe key
(`footprint:<kind>:<entity>:<target>`), so a repeat run updates the same
anomaly and keeps the analyst decision. No duplicate findings or proposals
are created.

`POST /api/engine/run` returns the footprint counts next to the behaviour
counts:

```json
{
  "run_id": "...",
  "anomalies_found": 6,
  "baselines_updated": 21,
  "events_scanned": 551,
  "proposals_created": 0,
  "footprint_edges": 23,
  "footprint_new_edges": 2,
  "footprint_findings": 2,
  "attack_paths": 3
}
```

### List footprints

```bash
curl http://localhost:8000/api/footprints
```

Each item has `entity_type`, `entity_key`, `known_edges`, `new_edges`,
`total_edges` and `last_seen`. Entities with new edges come first.

### Read one footprint

```bash
curl http://localhost:8000/api/footprints/ws-02
```

The response is flat and ready for a screen: `entity_type`, `entity_key`,
`known_count`, `new_count`, `known_edges` and `new_edges`. Each edge has its
`edge_kind`, `target`, `dst_port`, `status` (`known` or `new`), `count`,
`learned_count`, `detection_count`, `total_bytes`, `first_seen` and
`last_seen`. An unknown entity returns 404.

### See the new-edge findings

```bash
curl 'http://localhost:8000/api/anomalies?anomaly_type=new_destination'
curl 'http://localhost:8000/api/proposals?status=pending'
```

## How Attack Path Intelligence works

An **attack path** is an ordered chain of the findings that are already in the
`anomalies` table. One path is made for each linked group. Each step is one
finding: it keeps the anomaly id, the entity, the technique and the time.

**The linking rule.** A finding is placed on the hosts it concerns. The host
comes from the evidence field `hostname`, or from the entity key when the
finding is about a host itself. Two findings join the same path when they
**share a host**. So a login finding on a host, then a process finding on that
same host, then a network flow from that host form one chain. A finding with
no host joins findings of the same user instead. Steps are sorted by time,
earliest first. A group with one finding is still a path, so no finding is
lost.

With the demo data this rule gives three paths:

| Path | Host | Steps | Title |
|------|------|-------|-------|
| 1 | ws-01 | off-hours login by alice, 450 MB transfer from ws-01 | Suspected data theft from ws-01 |
| 2 | ws-02 | mimikatz.exe, new process on ws-02, 620 MB transfer to a new destination | Suspected data theft from ws-02 |
| 3 | ws-03 | 850 MB transfer from ws-03 | Suspected data theft from ws-03 |

The title is chosen from the techniques in the path: a path with exfiltration
is called data theft, a path with credential dumping is called a credential
dump, and a path with valid accounts is called a credential attack.

**The risk score** starts from the highest step score and adds 4 points for
each extra step (the chain is more risky than its worst finding). The result
is capped at 100, and the usual severity bands give `low` to `critical`.

**The technique table** is one fixed dictionary in
`backend/app/engine/techniques.py`. No external service is called. To add a
mapping, add one row.

| Anomaly type | MITRE ATT&CK technique |
|--------------|------------------------|
| `off_hours_login` | T1078 Valid Accounts |
| `new_login_pair` | T1078 Valid Accounts |
| `unusual_process_execution` | T1059 Command and Scripting Interpreter; T1003 OS Credential Dumping for mimikatz.exe and other known credential tools |
| `new_process_on_host` | T1204 User Execution |
| `abnormal_data_transfer` | T1041 Exfiltration Over C2 Channel |
| `new_destination` | T1041 Exfiltration Over C2 Channel |
| `unusual_activity_volume` | T1071 Application Layer Protocol |
| any other type | T1071 Application Layer Protocol (fallback) |

**Rebuild and identity.** Paths are stored in `attack_paths` and
`attack_path_steps` and rebuilt on each engine run. A path keeps its database
id when its host is the same, or when it still shares at least one finding
with the stored path. The status is kept, and a group that no longer exists is
removed with its steps. A second run therefore makes no duplicate path and
loses no analyst decision.

**One proposal per path.** Each path gets one proposal for the single most
useful containment action: `isolate_host` for the path host, or `disable_user`
when there is no host. The proposal is written to the existing
`proposed_actions` table with a normal audit row, so the approval queue works
with no change. A path that already has a proposal keeps it: a decided path is
never given a second one.

`POST /api/engine/run` returns the path count next to the other counts
(`attack_paths`).

### List attack paths

```bash
curl http://localhost:8000/api/attack-paths
```

Each item has `id`, `title`, `status`, `severity`, `risk_score`, `hostname`,
`start_time`, `end_time`, `step_count`, the `techniques` of its steps and the
`entities` it touches. The list is sorted by risk, highest first.

### Read one attack path

```bash
curl http://localhost:8000/api/attack-paths/1
```

The response has the same summary fields plus `steps`. Each step has
`step_order`, `anomaly_id`, `anomaly_type`, `technique_id`, `technique_name`,
`entity_type`, `entity_key` and `occurred_at`. Steps are in time order. An
unknown id returns 404.

## Real data in: the collector agent (Milestone 7)

The agent sends real events from a Windows or Linux machine to the API. It
needs Python 3.10 or newer and only the standard library. There is no pip
install step.

1. In the Flutter client, open the account menu and select **Data sources**
   (admins and owners only). Select **Create key**, give it a name such as
   `web-01 Linux`, and copy the key. It is shown only once.
2. Copy the machine's config: `cp config.example.json agent.json` in the
   `agent/` folder. Set `api_base_url` to the API address and `api_key` to
   the key. Keep only the sources for that machine.
3. Run `python run_agent.py --config agent.json`. Add `--once` to send one
   time and exit, or `--check-config` to only check the config file.

On Windows, start PowerShell with **Run as administrator** so the agent can
read the Security event log. On Linux, run the agent as a user that can read
`/var/log/auth.log` (or `/var/log/secure`), for example with `sudo`.

### Agent config (`agent/config.example.json`)

```json
{
  "api_base_url": "http://localhost:8000",
  "api_key": "tg_paste_your_key_here",
  "batch_size": 50,
  "poll_interval_seconds": 30,
  "heartbeat_interval_seconds": 300,
  "state_dir": "state",
  "sources": [
    {"name": "linux-auth", "type": "linux_auth", "path": "/var/log/auth.log"},
    {"name": "windows-security", "type": "windows_security", "max_events": 200},
    {"name": "app-json", "type": "json_lines", "path": "/var/log/app/events.jsonl"},
    {"name": "app-csv", "type": "csv", "path": "/var/log/app/events.csv"}
  ]
}
```

| Field | Meaning |
|-------|---------|
| `api_base_url` | API address, for example `http://localhost:8000` |
| `api_key` | Ingest key (`tg_...`) from the Data sources screen |
| `batch_size` | Events per POST to `/api/ingest` (default 50) |
| `poll_interval_seconds` | Seconds between polls (default 30) |
| `heartbeat_interval_seconds` | Seconds between heartbeats (default 300) |
| `state_dir` | Folder for `checkpoints.json` and `spool.jsonl` (default `state`) |
| `sources` | One or more sources. `type` is `linux_auth`, `windows_security`, `json_lines` or `csv`. File sources need `path`. `windows_security` accepts `max_events`. A source can set `hostname` and `os_name` labels. |

### Parser mapping

All timestamps are converted to UTC. `outcome` is stored in `raw.outcome`
because the API has no outcome column. `src_ip` goes to
`security_events.src_ip` for every event and to `network.src_ip` when a
destination is also known (that pair becomes a network flow). `login` and
`process_start` are the event types the Behaviour and Footprint engines use.

| Source record | `event_type` | user | host | IP | process | outcome |
|---------------|--------------|------|------|----|---------|---------|
| Linux sshd `Accepted ...` | `login` | SSH user | host | `src_ip` (remote) | - | `success` |
| Linux sshd `Failed password ...` | `login_failed` | tried user | host | `src_ip` | - | `failure` |
| Linux sshd `Invalid user ...` | `login_failed` | tried user | host | `src_ip` | - | `failure` (`raw.reason = invalid_user`) |
| Linux `sudo ... COMMAND=` | `process_start` | invoking user | host | - | command (`process.name`, `command_line`, `parent = sudo`) | `success` (`raw.target_user`) |
| Windows 4624 | `login` | `TargetUserName` | `Computer` | `IpAddress` (not local) | - | `success` |
| Windows 4625 | `login_failed` | `TargetUserName` | `Computer` | `IpAddress` | - | `failure` (`raw.Status`, `raw.SubStatus`) |
| Windows 4648 | `explicit_credentials` | `TargetUserName` | `Computer` | `IpAddress` | `ProcessName` | `attempted` (`raw.SubjectUserName`, `raw.TargetServerName`) |
| Windows 4688 | `process_start` | `SubjectUserName` | `Computer` | - | `NewProcessName`, `CommandLine`, `ParentProcessName` | `success` |
| JSON line / CSV row | `event_type` or `type` | `user` / `username` / `account` | `host` / `hostname` / `computer` | `src_ip`, `dst_ip`, `port`, `bytes_in`, `bytes_out` | `process` / `process_name`, `command` / `command_line` | `outcome` / `result` / `status` |

Machine accounts (names that end with `$`) and local loopback addresses on
Windows 4624 are skipped. A record without a readable timestamp, and any
non-event log line, is skipped and counted in the log.

### Restart, checkpoint and the offline spool

- Each source has one cursor in `state_dir/checkpoints.json`. For a log file
  it is the byte offset plus the file id. For the Windows event log it is the
  last `EventRecordID` read.
- A half-written last line of a file is not read until it ends with a newline.
  If the file is rotated (new file id) or becomes shorter than the offset,
  reading starts at byte 0.
- New events go to the local spool (`state_dir/spool.jsonl`) first, and the
  cursor is saved after that. A batch leaves the spool only after the API
  answers 201, so a crash or a restart does not lose events.
- If the API is down or answers an error, the agent logs the reason, keeps
  the events and tries again on the next poll. If the key is rejected (401),
  it logs that and keeps the events until the config has a valid key.
- The heartbeat sends the host name, agent version and spool count. The API
  stores `last_seen_at`, `agent_hostname` and `agent_version` on the key row.
- `windows_security` on a machine that is not Windows, without `wevtutil`,
  or without administrator rights stops at startup with a clear message
  (exit code 2). A missing log file is a warning; the agent reads it when the
  file appears.
- Log lines go to standard output with time, level and a short message.

### Heartbeat with curl

```bash
curl -X POST http://localhost:8000/api/ingest/heartbeat \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"hostname": "web-01", "agent_version": "0.1.0", "pending": 0}'
```

The answer has `key_name`, `organisation`, `events_received` and
`last_seen_at`. An unknown or revoked key gets 401.

## Run the backend tests

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest
cd ../agent
../backend/.venv/bin/python -m pytest tests
```

The tests use SQLite, so they do not need Postgres or Docker. The schema for
tests comes from the models directly (`create_all`); the Alembic migration is
the source of truth for a real database. There are 100 backend tests: the 67
tests from Milestones 1 to 5 (adapted to sign in), 24 account tests and 10
agent ingest tests. The agent folder has 28 more tests. They cover:
ingest and entity creation, network flow storage, baseline storage, all three
main anomaly rules, reason/evidence content, repeat-run idempotency, API
filters, detail responses and 404 handling. The approval tests cover the
proposal rules, proposal creation by the engine, repeat-run safety, approve,
reject (note required), a second decision returning 409, atomic bulk approve
and the audit rows written for creation and each decision. The footprint
tests cover edge building for all three kinds, the known/new split, one
finding per edge, the finding reaching the proposal queue, idempotent repeat
runs that keep a decision, and the two read endpoints. The attack path tests
cover the linking rule, the technique table and the mimikatz case, the step
order, the single proposal per path, idempotent rebuilds that keep the path id
and a decision, and the two read endpoints. The execution tests cover the
simulated result for each action type, the dry-run default, one run per
proposal, the stored result on a second call, 409 before approval, the failed
run and its safe state, the audit rows, the execute and execution endpoints,
the recent executions order, and the approve-and-execute flag. The report
tests cover the counts against the database, the anomaly breakdown, the
attack path steps, the audit order and the Markdown output. The account tests
cover register, login, wrong password, the common-password and length rules,
hashing in the database, the per-email and per-IP lockout and its expiry,
logout, refresh, idle and absolute session expiry, public routes, 401 on data
routes, every role's permissions, invite create/accept/reuse/expiry,
deactivation, plan change, organisation delete, ingest with a valid, missing,
revoked or foreign API key, two-organisation tenant isolation, and the demo
seed. The agent ingest tests cover the key list without the secret, event
and heartbeat counters, heartbeat 401 for unknown and revoked keys, key
fields on heartbeat, and tenant isolation for heartbeat and ingest. The agent
tests use real sample auth log lines, Windows event XML for 4624, 4625, 4648
and 4688, JSON lines and CSV, a fake `wevtutil` runner and clear failure
messages, batching, checkpoint save and restart without resend, partial
lines, log rotation, the offline spool and retry, a revoked key, and the
config checks. One backend test runs real log lines through the agent into
`POST /api/ingest` and checks the stored rows and key counters.

## Run the Flutter client

```bash
cd flutter_client
flutter create --platforms=web .   # adds any platform files that are missing
flutter pub get
flutter run -d chrome --dart-define=API_BASE_URL=http://localhost:8000
```

The base URL defaults to `http://localhost:8000`, so the `--dart-define` flag
is optional for local work. The app opens on a welcome screen with **Sign in**,
**Create an organisation** and **I have an invite code**. The session token is
kept in secure storage, so a reload keeps you signed in until the session
ends or you sign out. A slim account bar shows the organisation and the
signed-in user; its menu has **Team** (admins and owners only) and **Sign
out**. A 401 from the API returns to the welcome screen with a message.

Below the welcome and sign-in pages, the app has five tabs and nine data
screens plus the Team screen:

1. **Anomaly list** (tab): severity filter chips, pull-to-refresh, a "rescore"
   button, score and reason for each anomaly.
2. **Anomaly detail**: severity, score, full reason, evidence table and the
   source event.
3. **Approval queue** (tab): proposals with risk, target, description and the
   anomaly they came from. Filters: Pending, Approved and All. A pending card
   has **Approve** and **Reject**; reject asks for a note. An approved card
   shows **Run action**, and each card shows the execution state (not run, dry
   run done, done, failed) with the stored message. A refused or stale request
   shows the API message.
4. **Proposal detail**: the action, the decision state and the audit trail.
5. **Footprint** (tab): every entity, with its known edge count and a NEW
   badge when it has new edges.
6. **Footprint detail**: the known edges against the new edges, with the edge
   kind, target, bytes and sighting counts.
7. **Attack Paths** (tab): every linked path, highest risk first, with its
   severity, risk score, step count and technique ids.
8. **Attack path detail**: the chain as a vertical timeline. Each step shows
   the technique id and name, the entity, the anomaly type and the time.
9. **Report** (tab): the incident report. It shows the summary, the counts,
   each attack path with its steps, the executions and the audit trail in
   time order. The Markdown version is at `/api/reports/incident.md`.

10. **Team** (account menu, admin and owner): every user with role and
    active state, **Add user** (email, name, role) that shows the one-time
    invite code to copy, and Activate / Deactivate buttons. A new user chooses
    **I have an invite code** on the welcome screen and sets a password.

11. **Data sources** (account menu, admin and owner): every ingest key with
    its prefix, active or revoked state, last seen time, events received and
    the agent host and version. **Create key** asks for a name, then shows the
    plain key once with the Linux and Windows commands and a copy button for
    each. **Setup commands** shows the commands again (with a placeholder for
    the key, because the secret is not stored). **Revoke** asks first, then
    stops the key at once.

Decisions and executions record the signed-in user's email as the actor. The
client sends no analyst name header.

## Configuration

`.env.example` lists every setting with an example value and no real secrets.
The API reads environment variables; the Flutter client reads `API_BASE_URL`
at build time.

| Variable | Default | Meaning |
|----------|---------|---------|
| `DATABASE_URL` | `postgresql+psycopg://traceguard:traceguard@localhost:5432/traceguard` | Database for the API, Alembic and the seed |
| `TRACEGUARD_WINDOW_HOURS` | `24` | Display window setting |
| `EXECUTION_DRY_RUN` | `true` | Dry-run mode for approved actions (simulated either way) |
| `SESSION_IDLE_HOURS` | `12` | Session ends after this many hours without a request |
| `SESSION_MAX_HOURS` | `168` | Fixed maximum session age (7 days) |
| `LOGIN_MAX_FAILURES` | `5` | Failed sign-ins that trigger a lockout |
| `LOGIN_ATTEMPT_WINDOW_MINUTES` | `15` | Window for counting failures |
| `LOGIN_LOCKOUT_MINUTES` | `15` | Lockout length |
| `INVITE_EXPIRE_HOURS` | `72` | Lifetime of a one-time invite code |
| `DEMO_OWNER_EMAIL` | `owner@demo.traceguard.local` | Login email the seed gives the demo owner |
| `DEMO_OWNER_PASSWORD` | empty | Optional fixed demo password; leave empty to generate one |
| `DEMO_ORG_NAME` | `TRACEGUARD Demo` | Demo organisation name |
| `DEMO_ORG_SLUG` | `demo` | Demo organisation slug |
| `API_BASE_URL` (Flutter) | `http://localhost:8000` (local) | API base URL for the client |

## Limitations and next milestones

- PostgreSQL and Docker were not available on the machine that built
  Milestone 7. The new migration `0002` was checked on SQLite only.
- The Windows event log reader (`wevtutil`) is tested with sample XML and a
  fake command runner, not on a real Windows machine.
- The agent reads log files as a local user. On Linux, reading
  `/var/log/auth.log` usually needs `sudo` or membership of a log group.
- The agent has no service installer yet (systemd unit, Windows service).
  Start it from a terminal or with your own service wrapper.
- The agent sends events and heartbeats only. It does not pull commands or
  configuration from the server.
- There is no per-event deduplication key on the server. A crash after the
  API stored a batch and before the spool was rewritten can send that batch
  again.
- The executor is simulated. No real host, account or firewall is changed, so
  an execution record proves the flow, not a real containment.
- An execution cannot be undone or re-run through the API; a failure stays in
  the audit trail.
- No blocking, isolation or other automatic response. An analyst must decide.
- The engine rescans all events on each run; no incremental or streaming mode.
- The role set is fixed (owner, admin, analyst, viewer). There are no custom
  roles or per-object permissions yet.
- There is no email service: an invite is a one-time code that an admin copies
  and shares. There is no self-service "forgot password" flow yet.
- Sessions are Bearer tokens in secure storage. No cookie mode is implemented.
- Login lockout state is kept in the database and counts per email and per
  IP. Behind a reverse proxy, make sure the proxy passes the real client IP.
- The Alembic migration `0001` creates the whole schema on a fresh database.
  An older Milestone 5 SQLite demo file is not upgraded in place; start the
  demo database again with `alembic upgrade head` and `python -m app.seed`.
- CORS is open (`*`) for local development. Restrict it before a public
  deployment.
- Only the web platform folder is in the repository. `flutter_secure_storage`
  also works on Android once you add the Android platform folder
  (`flutter create --platforms=android .`).
- Footprint edges are rebuilt from the full event history on each run; the
  learning window is a fixed 70% split, not a calendar period.
- Attack paths link findings by a shared host only. A longer causal link (for
  example a user who moves between hosts) is not followed yet.
- A path status cannot be changed from the client yet; it stays `open`.
- Planned next engines: threat intelligence enrichment, correlation, risk
  scoring and response workflow.
