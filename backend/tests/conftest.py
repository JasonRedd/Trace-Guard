"""Shared test fixtures.

Tests run against SQLite so they do not need a Postgres server. The models
and engine use only portable SQLAlchemy types.
"""

import os
import pathlib

# This must be set before app modules are imported.
TEST_DB = pathlib.Path(__file__).parent / "test_traceguard.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB}"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.seed import seed  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_database():
    """Give every test an empty schema."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def seeded_db(db):
    """Load demo data (including injected anomalies) and run the engine."""
    result = seed(db)
    return result
