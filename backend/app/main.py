"""TRACEGUARD API entry point."""

import logging
import uuid
from contextlib import asynccontextmanager
from contextvars import ContextVar

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import config
from .api.anomalies import router as anomalies_router
from .api.attack_paths import router as attack_paths_router
from .api.auth import router as auth_router
from .api.connectors import router as connectors_router
from .api.executions import router as executions_router
from .api.footprints import router as footprints_router
from .api.ingest_keys import router as ingest_keys_router
from .api.orgs import router as orgs_router
from .api.proposals import router as proposals_router
from .api.reports import router as reports_router
from .api.users import router as users_router
from .auth import AuthContext, require_role
from .config import APP_NAME, APP_VERSION, CORS_ORIGINS, DOCS_ENABLED
from .database import get_db
from .engine import run_engine
from .ingest import router as ingest_router
from .schemas import EngineRunResult

@asynccontextmanager
async def lifespan(app: FastAPI):
    config.validate_production()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    docs_url="/docs" if DOCS_ENABLED else None,
    redoc_url="/redoc" if DOCS_ENABLED else None,
    openapi_url="/openapi.json" if DOCS_ENABLED else None,
    lifespan=lifespan,
)

_origins = CORS_ORIGINS if CORS_ORIGINS else ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    allow_credentials=False,
)

REQUEST_ID = ContextVar("request_id", default="-")

@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    rid = request.headers.get("X-Request-ID") or uuid.uuid4().hex
    token = REQUEST_ID.set(rid)
    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        return response
    finally:
        REQUEST_ID.reset(token)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] request_id=%(request_id)s %(message)s",
)


class _RequestIdFilter(logging.Filter):
    def filter(self, record):
        try:
            record.request_id = REQUEST_ID.get()
        except LookupError:
            record.request_id = "-"
        return True


for _handler in logging.getLogger().handlers:
    _handler.addFilter(_RequestIdFilter())

logger = logging.getLogger("traceguard")

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(orgs_router)
app.include_router(ingest_keys_router)
app.include_router(ingest_router)
app.include_router(connectors_router)
app.include_router(anomalies_router)
app.include_router(proposals_router)
app.include_router(footprints_router)
app.include_router(attack_paths_router)
app.include_router(executions_router)
app.include_router(reports_router)


@app.get("/", tags=["meta"])
def root() -> dict:
    return {
        "name": APP_NAME,
        "version": APP_VERSION,
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get("/api/health", tags=["meta"])
def health(db: Session = Depends(get_db)) -> dict:
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception:
        db_status = "error"
        logger.exception("health check database failure")
    status = "ok" if db_status == "ok" else "degraded"
    return {"status": status, "version": APP_VERSION, "database": db_status}


@app.post("/api/engine/run", response_model=EngineRunResult, tags=["engine"])
def engine_run(
    auth: AuthContext = Depends(require_role("analyst", "run the engine")),
    db: Session = Depends(get_db),
) -> EngineRunResult:
    result = run_engine(db, auth.org.id)
    return EngineRunResult(**result)
