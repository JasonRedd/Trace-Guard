"""Tests for Milestone 3 Footprint Intelligence.

Coverage:
  * edge building for all three edge kinds, and edge storage
  * the known/new split from the learning and detection windows
  * one finding per edge, even when the edge repeats in the detection window
  * the finding reaching the proposal queue through the anomaly table
  * idempotent repeat runs that keep analyst decisions
  * the footprint read endpoints
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.engine import run_engine
from app.engine.footprint import (
    KNOWN_EDGE_MIN_OBSERVATIONS,
    collect_edges,
    detect_new_edges,
)
from app.ingest import store_events
from app.models import Anomaly, FootprintEdge, NetworkFlow, ProposedAction, SecurityEvent
from app.schemas import AssetRef, EventIn, NetworkInfo, ProcessInfo

START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
CUTOFF = START + timedelta(days=5)


def _login(when: datetime, user: str, host: str) -> EventIn:
    return EventIn(
        event_type="login",
        timestamp=when,
        user=user,
        asset=AssetRef(hostname=host),
        source="test",
    )


def _process(when: datetime, user: str, host: str, name: str) -> EventIn:
    return EventIn(
        event_type="process_start",
        timestamp=when,
        user=user,
        asset=AssetRef(hostname=host),
        process=ProcessInfo(name=name),
        source="test",
    )


def _flow(
    when: datetime,
    user: str,
    host: str,
    dst_ip: str,
    dst_port: int,
    bytes_out: int,
    bytes_in: int = 0,
) -> EventIn:
    return EventIn(
        event_type="network_flow",
        timestamp=when,
        user=user,
        asset=AssetRef(hostname=host),
        network=NetworkInfo(
            src_ip="10.0.0.5",
            dst_ip=dst_ip,
            dst_port=dst_port,
            bytes_out=bytes_out,
            bytes_in=bytes_in,
        ),
        source="test",
    )


def _stored_events(db) -> list[SecurityEvent]:
    return list(db.scalars(select(SecurityEvent)))


def _stored_flows(db) -> list[NetworkFlow]:
    return list(db.scalars(select(NetworkFlow).order_by(NetworkFlow.timestamp)))


# ---------------------------------------------------------------------------
# Edge building
# ---------------------------------------------------------------------------
def test_edges_cover_all_three_kinds_and_are_stored(db, org_ctx):
    store_events(
        db,
        [
            _login(START, "alice", "ws-01"),
            _process(START, "alice", "ws-01", "chrome.exe"),
            _flow(START, "alice", "ws-01", "10.0.0.10", 443, 1000, 2000),
        ],
        org_ctx["org"].id,
    )
    run_engine(db, org_ctx["org"].id)

    rows = list(db.scalars(select(FootprintEdge)))
    kinds = {row.edge_kind for row in rows}
    assert kinds == {"login_to_host", "host_to_destination", "host_to_process"}

    destination = next(row for row in rows if row.edge_kind == "host_to_destination")
    assert destination.entity_key == "ws-01"
    assert destination.target == "10.0.0.10:443"
    assert destination.dst_port == 443
    assert destination.total_bytes == 3000
    assert destination.learned_count + destination.detection_count == 1
    assert destination.first_seen == destination.last_seen

    # One row per (entity, edge kind, target).
    keys = {(row.entity_key, row.edge_kind, row.target) for row in rows}
    assert len(keys) == len(rows)


# ---------------------------------------------------------------------------
# Known / new split
# ---------------------------------------------------------------------------
def test_known_and_new_split_uses_the_learning_window(db, org_ctx):
    events = [_login(START + timedelta(days=day), "alice", "ws-01") for day in range(3)]
    events += [
        _flow(START + timedelta(days=day), "alice", "ws-01", "10.0.0.10", 443, 1000)
        for day in range(4)
    ]
    # Detection window: a known pair repeats, plus two new edges.
    events.append(_login(START + timedelta(days=8), "alice", "ws-02"))
    events.append(_flow(START + timedelta(days=8), "alice", "ws-01", "10.0.0.10", 443, 1000))
    events.append(_flow(START + timedelta(days=8), "alice", "ws-01", "203.0.113.77", 8443, 620, 3))

    store_events(db, events, org_ctx["org"].id)
    edges = collect_edges(_stored_events(db), _stored_flows(db), cutoff=CUTOFF)

    known_pair = edges[("alice", "login_to_host", "ws-01")]
    assert known_pair.learned_count == KNOWN_EDGE_MIN_OBSERVATIONS
    assert known_pair.is_known
    assert not known_pair.is_new

    new_pair = edges[("alice", "login_to_host", "ws-02")]
    assert new_pair.learned_count == 0
    assert new_pair.detection_count == 1
    assert new_pair.is_new

    known_destination = edges[("ws-01", "host_to_destination", "10.0.0.10:443")]
    assert known_destination.is_known

    new_destination = edges[("ws-01", "host_to_destination", "203.0.113.77:8443")]
    assert new_destination.is_new
    assert new_destination.total_bytes == 623

    # An edge seen once in learning and never again is not a finding.
    events.append(_process(START + timedelta(days=1), "alice", "ws-01", "cmd.exe"))
    store_events(db, [events[-1]], org_ctx["org"].id)
    edges = collect_edges(_stored_events(db), _stored_flows(db), cutoff=CUTOFF)
    lone = edges[("ws-01", "host_to_process", "cmd.exe")]
    assert lone.learned_count == 1
    assert not lone.is_new
    assert all(candidate.entity_key != "cmd.exe" for candidate in detect_new_edges(edges))


def test_login_pair_risk_rises_with_another_finding(db, org_ctx):
    store_events(
        db,
        [
            # A new host edge makes the new login pair on the same host medium.
            _flow(
                START + timedelta(days=8),
                "alice",
                "ws-09",
                "203.0.113.9",
                443,
                20 * 1024 * 1024,
            ),
            _login(START + timedelta(days=8), "alice", "ws-09"),
        ],
        org_ctx["org"].id,
    )
    edges = collect_edges(_stored_events(db), _stored_flows(db), cutoff=CUTOFF)
    findings = {finding.anomaly_type: finding for finding in detect_new_edges(edges)}

    assert findings["new_login_pair"].severity == "medium"
    assert findings["new_destination"].severity == "critical"


# ---------------------------------------------------------------------------
# One finding per edge
# ---------------------------------------------------------------------------
def test_finding_is_raised_once_per_edge_not_per_event(db, org_ctx):
    # Enough learning-window history that the five flows below fall in the
    # detection window when the engine computes its own cutoff.
    store_events(
        db,
        [_login(START + timedelta(hours=hour), "alice", "ws-01") for hour in range(20)],
        org_ctx["org"].id,
    )
    store_events(
        db,
        [
            _flow(
                START + timedelta(days=8, hours=hour),
                "bob",
                "ws-02",
                "198.51.100.99",
                4444,
                20 * 1024 * 1024,
                5,
            )
            for hour in range(5)
        ],
        org_ctx["org"].id,
    )
    events = _stored_events(db)
    edges = collect_edges(events, _stored_flows(db), cutoff=CUTOFF)
    edge = edges[("ws-02", "host_to_destination", "198.51.100.99:4444")]
    assert edge.detection_count == 5
    assert edge.is_new

    findings = detect_new_edges(edges)
    assert len(findings) == 1
    assert findings[0].anomaly_type == "new_destination"
    assert findings[0].severity == "critical"
    assert findings[0].evidence["total_bytes"] == 5 * 20 * 1024 * 1024 + 25

    # A repeat engine run keeps one anomaly and one proposal, not five.
    run_engine(db, org_ctx["org"].id)
    run_engine(db, org_ctx["org"].id)
    assert db.scalar(
        select(func.count()).select_from(Anomaly).where(Anomaly.anomaly_type == "new_destination")
    ) == 1
    assert db.scalar(select(func.count()).select_from(ProposedAction)) >= 1


# ---------------------------------------------------------------------------
# Findings reach the existing approval path
# ---------------------------------------------------------------------------
def test_footprint_findings_create_pending_proposals(client, seeded_db):
    anomalies = client.get("/api/anomalies", params={"anomaly_type": "new_destination"}).json()
    assert len(anomalies) == 1
    assert anomalies[0]["entity_key"] == "ws-02"
    assert anomalies[0]["severity"] == "critical"
    assert anomalies[0]["reason"]

    proposals = client.get("/api/proposals", params={"anomaly_id": anomalies[0]["id"]}).json()
    by_action = {proposal["action_type"]: proposal for proposal in proposals}
    assert set(by_action) == {"block_destination", "isolate_host"}
    assert by_action["block_destination"]["target"] == "203.0.113.77"
    assert by_action["block_destination"]["risk_level"] == "critical"
    assert all(proposal["status"] == "pending" for proposal in proposals)

    process = client.get("/api/anomalies", params={"anomaly_type": "new_process_on_host"}).json()
    assert len(process) == 1
    assert process[0]["entity_key"] == "ws-02"
    assert process[0]["severity"] == "medium"
    process_proposals = client.get(
        "/api/proposals", params={"anomaly_id": process[0]["id"]}
    ).json()
    assert any(
        proposal["action_type"] == "kill_process" and proposal["target"] == "mimikatz.exe"
        for proposal in process_proposals
    )


def test_new_login_pair_rule_proposes_review(db):
    from types import SimpleNamespace

    from app.engine.proposals import propose_for

    anomaly = SimpleNamespace(
        anomaly_type="new_login_pair",
        entity_type="user",
        entity_key="alice",
        severity="medium",
        evidence={"hostname": "ws-09"},
    )
    specs = propose_for(anomaly)
    by_action = {spec.action_type: spec for spec in specs}
    assert by_action["investigate_entity"].target == "alice->ws-09"
    assert by_action["disable_user"].target == "alice"


# ---------------------------------------------------------------------------
# Idempotent runs keep decisions
# ---------------------------------------------------------------------------
def test_repeat_run_keeps_footprint_decisions(client, seeded_db, db):
    anomaly = db.scalar(select(Anomaly).where(Anomaly.anomaly_type == "new_destination"))
    assert anomaly is not None
    proposal = db.scalar(select(ProposedAction).where(ProposedAction.anomaly_id == anomaly.id))
    assert proposal is not None

    assert client.post(f"/api/proposals/{proposal.id}/approve").status_code == 200

    anomaly_count = db.scalar(select(func.count()).select_from(Anomaly))
    proposal_count = db.scalar(select(func.count()).select_from(ProposedAction))
    edge_count = db.scalar(select(func.count()).select_from(FootprintEdge))

    body = client.post("/api/engine/run").json()
    assert body["footprint_findings"] >= 1
    assert body["footprint_new_edges"] == body["footprint_findings"]

    db.expire_all()
    assert db.scalar(select(func.count()).select_from(Anomaly)) == anomaly_count
    assert db.scalar(select(func.count()).select_from(ProposedAction)) == proposal_count
    assert db.scalar(select(func.count()).select_from(FootprintEdge)) == edge_count

    refreshed = db.get(ProposedAction, proposal.id)
    assert refreshed.status == "approved"
    assert refreshed.decided_by == "owner@test.traceguard.local"


# ---------------------------------------------------------------------------
# Read endpoints
# ---------------------------------------------------------------------------
def test_footprint_list_and_detail(client, seeded_db):
    listing = client.get("/api/footprints")
    assert listing.status_code == 200
    body = listing.json()
    assert body

    keys = [item["entity_key"] for item in body]
    assert "ws-01" in keys
    assert "alice" in keys
    assert body[0]["entity_key"] == "ws-02", "Entities with new edges come first."
    assert body[0]["new_edges"] >= 2
    for item in body:
        assert item["total_edges"] == item["known_edges"] + item["new_edges"]

    detail = client.get("/api/footprints/ws-02")
    assert detail.status_code == 200
    data = detail.json()
    assert data["entity_key"] == "ws-02"
    assert data["entity_type"] == "host"
    assert data["known_count"] == len(data["known_edges"]) > 0
    assert data["new_count"] == len(data["new_edges"]) >= 2

    new_targets = {edge["target"] for edge in data["new_edges"]}
    assert "mimikatz.exe" in new_targets
    assert "203.0.113.77:8443" in new_targets
    assert all(edge["status"] == "new" for edge in data["new_edges"])
    assert all(edge["status"] == "known" for edge in data["known_edges"])

    user = client.get("/api/footprints/alice").json()
    assert user["entity_type"] == "user"
    assert any(edge["edge_kind"] == "login_to_host" for edge in user["known_edges"])

    assert client.get("/api/footprints/does-not-exist").status_code == 404
