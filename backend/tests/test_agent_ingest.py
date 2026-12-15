"""Tests for ingest key heartbeat, counters and agent auth (Milestone 7)."""

from sqlalchemy import func, select

from app.models import IngestApiKey, SecurityEvent, User
from app.auth import create_session
from app.security import hash_password


def _event(index: int = 0) -> dict:
    return {
        "event_type": "login",
        "timestamp": "2026-12-15T07:10:00Z",
        "user": "alice",
        "src_ip": "203.0.113.10",
        "asset": {"hostname": "web-01", "os": "Linux"},
        "source": "linux_auth",
        "raw": {"outcome": "success", "note": index},
    }


def _heartbeat(host: str = "web-01", version: str = "0.1.0") -> dict:
    return {"hostname": host, "agent_version": version, "pending": 0}


def test_key_list_never_shows_the_secret_or_hash(client, db):
    created = client.post("/api/ingest-keys", json={"name": "prod-linux"}).json()
    listed = client.get("/api/ingest-keys").json()
    assert len(listed) == 1
    item = listed[0]
    assert "api_key" not in item
    assert "key_hash" not in item
    assert created["api_key"].startswith(item["prefix"])
    assert item["events_received"] == 0
    assert item["last_seen_at"] is None
    assert item["agent_hostname"] is None


def test_ingest_sets_src_ip_and_counts_events(client, anon_client, ingest_headers, db):
    first = anon_client.post("/api/ingest", json=_event(0), headers=ingest_headers)
    assert first.status_code == 201
    second = anon_client.post(
        "/api/ingest", json=[_event(1), _event(2)], headers=ingest_headers
    )
    assert second.status_code == 201

    event = db.scalar(select(SecurityEvent).where(SecurityEvent.raw["note"].as_integer() == 0))
    assert event is not None
    assert event.src_ip == "203.0.113.10"
    assert event.hostname == "web-01"
    assert event.username == "alice"

    key = db.scalar(select(IngestApiKey))
    assert key.events_received == 3
    assert key.last_used_at is not None
    assert key.last_seen_at is not None

    listed = client.get("/api/ingest-keys").json()[0]
    assert listed["events_received"] == 3
    assert listed["last_seen_at"] is not None


def test_heartbeat_records_host_version_time_and_events(client, anon_client, ingest_headers):
    response = anon_client.post(
        "/api/ingest/heartbeat", json=_heartbeat("web-01", "0.1.0"), headers=ingest_headers
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["key_name"] == "test-agent"
    assert body["organisation"] == "Test Org"
    assert body["hostname"] == "web-01"
    assert body["agent_version"] == "0.1.0"
    assert body["last_seen_at"] is not None

    listed = client.get("/api/ingest-keys").json()[0]
    assert listed["agent_hostname"] == "web-01"
    assert listed["agent_version"] == "0.1.0"
    assert listed["last_seen_at"] is not None
    # Heartbeat also counts as key use.
    assert listed["last_used_at"] is not None

    anon_client.post("/api/ingest", json=_event(), headers=ingest_headers)
    answer = anon_client.post(
        "/api/ingest/heartbeat", json=_heartbeat("web-01", "0.1.0"), headers=ingest_headers
    )
    assert answer.json()["events_received"] == 1


def test_heartbeat_needs_a_valid_key(anon_client):
    assert anon_client.post("/api/ingest/heartbeat", json=_heartbeat()).status_code == 401
    assert (
        anon_client.post(
            "/api/ingest/heartbeat", json=_heartbeat(), headers={"X-API-Key": "tg_unknown"}
        ).status_code
        == 401
    )


def test_revoked_key_gets_401_for_ingest_and_heartbeat(client, anon_client, ingest_headers, db):
    assert anon_client.post("/api/ingest/heartbeat", json=_heartbeat(), headers=ingest_headers).status_code == 200
    key_id = client.get("/api/ingest-keys").json()[0]["id"]
    assert client.delete(f"/api/ingest-keys/{key_id}").status_code == 200
    # A second revoke is safe and keeps the first revoke time.
    assert client.delete(f"/api/ingest-keys/{key_id}").status_code == 200

    assert anon_client.post("/api/ingest", json=_event(), headers=ingest_headers).status_code == 401
    assert anon_client.post("/api/ingest/heartbeat", json=_heartbeat(), headers=ingest_headers).status_code == 401
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 0
    key = db.get(IngestApiKey, key_id)
    assert key.revoked_at is not None
    assert key.events_received == 0


def test_heartbeat_rejects_blank_fields(client, anon_client, ingest_headers):
    bad = anon_client.post(
        "/api/ingest/heartbeat",
        json={"hostname": "", "agent_version": "0.1.0"},
        headers=ingest_headers,
    )
    assert bad.status_code == 422
    bad = anon_client.post(
        "/api/ingest/heartbeat",
        json={"hostname": "web-01", "agent_version": ""},
        headers=ingest_headers,
    )
    assert bad.status_code == 422


def _other_org_client(db):
    """A second organisation with its own owner session and client."""
    from fastapi.testclient import TestClient

    from app.main import app
    from app.models import Organisation

    org = Organisation(name="Other Org", slug="other-org", plan="free", is_active=True)
    db.add(org)
    db.flush()
    user = User(
        org_id=org.id,
        email="owner@other.traceguard.local",
        password_hash=hash_password("Other-Owner-Pass-2026"),
        full_name="Other Owner",
        role="owner",
        is_active=True,
    )
    db.add(user)
    db.flush()
    token, _ = create_session(db, user)
    db.commit()
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})


def test_key_of_other_org_cannot_heartbeat_or_ingest_into_this_org(
    client, anon_client, db, org_ctx
):
    other = _other_org_client(db)
    other_key = other.post("/api/ingest-keys", json={"name": "other-agent"}).json()["api_key"]
    headers = {"X-API-Key": other_key}

    # The other org's agent writes with its own key: the row goes to the other org.
    assert anon_client.post("/api/ingest", json=_event(), headers=headers).status_code == 201
    assert anon_client.post("/api/ingest/heartbeat", json=_heartbeat("other-host"), headers=headers).status_code == 200

    # The first org sees no events and no key change.
    assert db.scalar(
        select(func.count()).select_from(SecurityEvent).where(SecurityEvent.org_id == org_ctx["org"].id)
    ) == 0
    mine = client.get("/api/ingest-keys").json()
    assert mine == []
    other_key_id = other.get("/api/ingest-keys").json()[0]["id"]
    assert client.delete(f"/api/ingest-keys/{other_key_id}").status_code == 404
    assert other.get("/api/ingest-keys").json()[0]["revoked_at"] is None
    assert other.get("/api/ingest-keys").json()[0]["events_received"] == 1

    # The first org cannot use its own key to touch the other org.
    my_key = client.post("/api/ingest-keys", json={"name": "mine"}).json()["api_key"]
    assert anon_client.post("/api/ingest", json=_event(), headers={"X-API-Key": my_key}).status_code == 201
    assert other.get("/api/ingest-keys").json()[0]["events_received"] == 1
    assert db.scalar(
        select(func.count()).select_from(SecurityEvent).where(SecurityEvent.org_id == org_ctx["org"].id)
    ) == 1
