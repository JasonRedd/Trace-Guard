"""TRACEGUARD API entry point.

Run with:  uvicorn app.main:app --reload

The schema is managed by Alembic (``alembic upgrade head``). The server does
not create tables and does not load demo data on startup. Public routes are
only ``/`` and ``/api/health`` plus register, login and invite acceptance.
Everything else needs a signed-in user, except the ingest route, which needs
an ingest API key.
"""

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .api.anomalies import router as anomalies_router
from .api.attack_paths import router as attack_paths_router
from .api.auth import router as auth_router
from .api.executions import router as executions_router
from .api.footprints import router as footprints_router
from .api.ingest_keys import router as ingest_keys_router
from .api.orgs import router as orgs_router
from .api.proposals import router as proposals_router
from .api.reports import router as reports_router
from .api.users import router as users_router
from .auth import AuthContext, require_role
from .config import APP_NAME, APP_VERSION
from .database import get_db
from .engine import run_engine
from .ingest import router as ingest_router
from .schemas import EngineRunResult

app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=(
        "TRACEGUARD is a multi-tenant security operations app. Organisations "
        "sign up, invite users with roles (owner, admin, analyst, viewer) and "
        "send events with an ingest API key. Behaviour Intelligence scores "
        "events against learned baselines, Footprint Intelligence flags new "
        "relationships, Attack Path Intelligence links findings into ordered "
        "chains, and an analyst approves containment actions. The executor "
        "is simulated: no real host, account or firewall changes. Every "
        "organisation sees only its own data."
    ),
)

# The Flutter web client runs on a different port, so allow cross-origin calls.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(orgs_router)
app.include_router(ingest_keys_router)
app.include_router(ingest_router)
app.include_router(anomalies_router)
app.include_router(proposals_router)
app.include_router(footprints_router)
app.include_router(attack_paths_router)
app.include_router(executions_router)
app.include_router(reports_router)


@app.get("/", tags=["meta"])
def root() -> dict:
    """Small public landing response with links for a human reader."""
    return {
        "name": APP_NAME,
        "version": APP_VERSION,
        "docs": "/docs",
        "health": "/api/health",
        "register": "POST /api/auth/register",
        "login": "POST /api/auth/login",
        "me": "/api/auth/me",
        "users": "/api/users",
        "ingest": "POST /api/ingest (X-API-Key header)",
        "engine_run": "POST /api/engine/run",
        "anomalies": "/api/anomalies",
        "proposals": "/api/proposals?status=pending",
        "audit_recent": "/api/audit/recent",
        "footprints": "/api/footprints",
        "attack_paths": "/api/attack-paths",
        "executions": "/api/executions",
        "incident_report": "/api/reports/incident",
        "incident_markdown": "/api/reports/incident.md",
    }


@app.get("/api/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok", "version": APP_VERSION}


@app.post("/api/engine/run", response_model=EngineRunResult, tags=["engine"])
def engine_run(
    auth: AuthContext = Depends(require_role("analyst", "run the engine")),
    db: Session = Depends(get_db),
) -> EngineRunResult:
    """Rebuild baselines, edges and attack paths, then rescan all events.

    Behaviour Intelligence, Footprint Intelligence and Attack Path
    Intelligence all run here, only for the caller's organisation. It is safe
    to call again; repeat runs update the same rows.
    """
    result = run_engine(db, auth.org.id)
    return EngineRunResult(**result)
