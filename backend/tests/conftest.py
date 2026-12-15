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

# This must be set before app modules are imported.
TEST_DB = pathlib.Path(__file__).parent / "test_traceguard.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB}"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.auth import create_session  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Organisation, User  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.seed import seed_data  # noqa: E402

TEST_EMAIL = "owner@test.traceguard.local"
TEST_PASSWORD = "Test-Owner-Pass-2026"


@pytest.fixture(autouse=True)
def fresh_database():
    """Give every test an empty schema."""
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
    """A test organisation with one active owner and a valid session token."""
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
    """A client with no session token."""
    return TestClient(app)


@pytest.fixture
def client(org_ctx) -> TestClient:
    """A client signed in as the owner of the test organisation."""
    return TestClient(app, headers={"Authorization": f"Bearer {org_ctx['token']}"})


@pytest.fixture
def ingest_headers(client) -> dict:
    """Create an ingest key for the test organisation and return its header."""
    response = client.post("/api/ingest-keys", json={"name": "test-agent"})
    assert response.status_code == 201, response.text
    return {"X-API-Key": response.json()["api_key"]}


@pytest.fixture
def seeded_db(db, org_ctx):
    """Load demo data into the test organisation and run the engine."""
    result = seed_data(db, org_ctx["org"].id)
    return result
