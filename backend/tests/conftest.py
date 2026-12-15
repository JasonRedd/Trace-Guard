"""Shared test fixtures.

Tests run against SQLite so they do not need a Postgres server. The models
and engine use only portable SQLAlchemy types.

Every test gets one ready-to-use organisation (``org_ctx``) and an owner
session. The ``client`` fixture sends that session as a Bearer token, so
tests about data and behaviour do not have to sign in first. Tests about
auth itself use a plain ``anon_client`` (no token).
"""

import os
import pathlib

TEST_DB = pathlib.Path(__file__).parent / "test_traceguard.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB}"
os.environ.setdefault("CONNECTOR_SECRET_KEY", "traceguard-test-connector-key")

import pytest
from fastapi.testclient import TestClient

from app.auth import create_session
from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Organisation, User
from app.security import hash_password
from app.seed import seed_data

TEST_EMAIL = "owner@test.traceguard.local"
TEST_PASSWORD = "Test-Owner-Pass-2026"


@pytest.fixture(autouse=True)
def fresh_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def org_ctx(db):
    org = Organisation(name="Test Org", slug="test-org", plan="free", is_active=True)
    db.add(org)
    db.flush()
    user = User(
        org_id=org.id,
        email=TEST_EMAIL,
        password_hash=hash_password(TEST_PASSWORD),
        full_name="Test Owner",
        role="owner",
        is_active=True,
    )
    db.add(user)
    db.flush()
    token, session = create_session(db, user)
    db.commit()
    return {"org": org, "user": user, "token": token, "session": session}


@pytest.fixture
def anon_client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def client(org_ctx) -> TestClient:
    return TestClient(app, headers={"Authorization": f"Bearer {org_ctx['token']}"})


@pytest.fixture
def ingest_headers(client) -> dict:
    response = client.post("/api/ingest-keys", json={"name": "test-agent"})
    assert response.status_code == 201, response.text
    return {"X-API-Key": response.json()["api_key"]}


@pytest.fixture
def seeded_db(db, org_ctx):
    result = seed_data(db, org_ctx["org"].id)
    return result
