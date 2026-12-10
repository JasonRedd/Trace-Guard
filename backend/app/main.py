"""TRACEGUARD API entry point.

Run with:  uvicorn app.main:app --reload
"""

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .api.anomalies import router as anomalies_router
from .api.footprints import router as footprints_router
from .api.proposals import router as proposals_router
from .config import APP_NAME, APP_VERSION
from .database import Base, engine, get_db
from .engine import run_engine
from .ingest import router as ingest_router
from .schemas import EngineRunResult


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Create tables at startup for this local-first milestone.

    A production system would use migrations (for example Alembic). The
    project keeps ``create_all`` so ``docker compose up`` works with one step.
    """
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=(
        "Milestone 1: ingest, storage, Behaviour Intelligence scoring and "
        "anomaly review. Milestone 2: human-in-the-loop approval queue. "
        "Milestone 3: Footprint Intelligence learns the normal relationships "
        "of each entity and flags new edges. Nothing is contained automatically."
    ),
    lifespan=lifespan,
)

# The Flutter web client runs on a different port, so allow cross-origin calls.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest_router)
app.include_router(anomalies_router)
app.include_router(proposals_router)
app.include_router(footprints_router)


@app.get("/", tags=["meta"])
def root() -> dict:
    """Small landing response with links for a human reader."""
    return {
        "name": APP_NAME,
        "version": APP_VERSION,
        "docs": "/docs",
        "anomalies": "/api/anomalies",
        "proposals": "/api/proposals?status=pending",
        "audit_recent": "/api/audit/recent",
        "footprints": "/api/footprints",
        "ingest": "POST /api/ingest",
        "engine_run": "POST /api/engine/run",
    }


@app.get("/api/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok", "version": APP_VERSION}


@app.post("/api/engine/run", response_model=EngineRunResult, tags=["engine"])
def engine_run(db: Session = Depends(get_db)) -> EngineRunResult:
    """Rebuild baselines and footprint edges, then rescan all events.

    Behaviour Intelligence and Footprint Intelligence both run here. This
    endpoint is also called by the seed script. It is safe to call again;
    repeat runs update the same anomaly rows.
    """
    result = run_engine(db)
    return EngineRunResult(**result)
