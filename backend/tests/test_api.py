"""Tests for the anomaly listing and detail endpoints."""

from app.models import Anomaly


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_list_anomalies_sorted_by_score(client, seeded_db):
    response = client.get("/api/anomalies")
    assert response.status_code == 200
    body = response.json()
    assert len(body) >= 3

    scores = [item["score"] for item in body]
    assert scores == sorted(scores, reverse=True)

    first = body[0]
    for field in ("id", "entity_type", "entity_key", "anomaly_type", "severity", "reason"):
        assert first[field] not in (None, "")


def test_list_anomalies_filters(client, seeded_db):
    response = client.get("/api/anomalies", params={"severity": "critical"})
    assert response.status_code == 200
    assert all(item["severity"] == "critical" for item in response.json())

    response = client.get("/api/anomalies", params={"entity_type": "network_flow"})
    assert response.status_code == 200
    assert response.json()
    assert all(item["entity_type"] == "network_flow" for item in response.json())

    response = client.get("/api/anomalies", params={"severity": "impossible"})
    assert response.status_code == 422


def test_anomaly_detail_contains_evidence_and_event(client, seeded_db):
    listing = client.get("/api/anomalies").json()
    anomaly_id = listing[0]["id"]

    response = client.get(f"/api/anomalies/{anomaly_id}")
    assert response.status_code == 200
    body = response.json()

    assert body["anomaly"]["id"] == anomaly_id
    assert body["evidence"]
    assert body["event"] is not None
    assert body["event"]["id"] == body["anomaly"]["event_id"]


def test_anomaly_detail_404(client):
    response = client.get("/api/anomalies/999999")
    assert response.status_code == 404


def test_engine_endpoint_scans_and_returns_counts(client, seeded_db):
    response = client.post("/api/engine/run")
    assert response.status_code == 200
    body = response.json()
    assert body["events_scanned"] > 0
    assert body["baselines_updated"] > 0
    assert body["anomalies_found"] >= 3


def test_engine_endpoint_on_empty_database(client):
    response = client.post("/api/engine/run")
    assert response.status_code == 200
    body = response.json()
    assert body["events_scanned"] == 0
    assert body["anomalies_found"] == 0
    assert client.get("/api/anomalies").json() == []


def test_ingest_then_engine_via_api(client, ingest_headers):
    payload = {
        "event_type": "login",
        "timestamp": "2026-12-08T03:10:00Z",
        "user": "eve",
        "asset": {"hostname": "ws-77", "ip": "10.0.0.77"},
    }
    assert client.post("/api/ingest", json=payload, headers=ingest_headers).status_code == 201

    # No baseline yet, so the engine must not invent an anomaly.
    response = client.post("/api/engine/run")
    assert response.status_code == 200
    assert response.json()["anomalies_found"] == 0
