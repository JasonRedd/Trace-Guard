"""Tests for the ingest endpoint and entity upsert logic."""

from sqlalchemy import func, select

from app.models import ActivityUser, Asset, NetworkFlow, SecurityEvent


def _login_payload() -> dict:
    return {
        "event_type": "login",
        "timestamp": "2026-12-08T09:15:00Z",
        "user": "dave",
        "asset": {"hostname": "ws-99", "ip": "10.0.0.99", "os": "Windows 11"},
        "source": "unit-test",
        "raw": {"note": "single event"},
    }


def test_ingest_single_event_creates_entities(client, db, ingest_headers):
    response = client.post("/api/ingest", json=_login_payload(), headers=ingest_headers)

    assert response.status_code == 201
    body = response.json()
    assert body["accepted"] == 1
    assert body["stored"] == 1
    assert len(body["event_ids"]) == 1

    event = db.scalar(select(SecurityEvent))
    assert event is not None
    assert event.event_type == "login"
    assert event.username == "dave"

    user = db.scalar(select(ActivityUser).where(ActivityUser.username == "dave"))
    asset = db.scalar(select(Asset).where(Asset.hostname == "ws-99"))
    assert user is not None and asset is not None
    assert asset.ip_address == "10.0.0.99"


def test_ingest_network_event_creates_flow(client, db, ingest_headers):
    payload = {
        "event_type": "network_flow",
        "timestamp": "2026-12-08T10:00:00Z",
        "user": "dave",
        "asset": {"hostname": "ws-99", "ip": "10.0.0.99"},
        "network": {
            "src_ip": "10.0.0.99",
            "dst_ip": "10.0.0.10",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes_out": 2_000_000,
            "bytes_in": 500_000,
        },
        "source": "unit-test",
    }

    response = client.post("/api/ingest", json=[payload, _login_payload()], headers=ingest_headers)

    assert response.status_code == 201
    assert response.json()["stored"] == 2
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 2
    assert db.scalar(select(func.count()).select_from(ActivityUser)) == 1
    assert db.scalar(select(func.count()).select_from(Asset)) == 1

    flow = db.scalar(select(NetworkFlow))
    assert flow is not None
    assert flow.dst_port == 443
    assert flow.total_bytes == 2_500_000
    assert flow.user.username == "dave"


def test_ingest_rejects_empty_batch(client, ingest_headers):
    response = client.post("/api/ingest", json=[], headers=ingest_headers)
    assert response.status_code == 422


def test_ingest_rejects_bad_timestamp(client, ingest_headers):
    payload = _login_payload()
    payload["timestamp"] = "not-a-date"
    response = client.post("/api/ingest", json=payload, headers=ingest_headers)
    assert response.status_code == 422
