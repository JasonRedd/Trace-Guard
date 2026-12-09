"""Tests for the Milestone 2 approval queue.

Coverage:
  * the rule-based proposal generator
  * proposal creation by the engine, and repeat-run safety
  * approve and reject, with the analyst header
  * a second decision returning 409
  * atomic bulk approve
  * audit rows written for creation and every decision
"""

from types import SimpleNamespace

from sqlalchemy import func, select

from app.engine import run_engine
from app.engine.proposals import propose_for
from app.models import Anomaly, ProposalAudit, ProposedAction


def _anomaly(**overrides) -> SimpleNamespace:
    """Small stand-in with only the fields the rules read."""
    values = {
        "anomaly_type": "off_hours_login",
        "entity_type": "user",
        "entity_key": "alice",
        "severity": "critical",
        "evidence": {},
    }
    values.update(overrides)
    return SimpleNamespace(**values)


# ---------------------------------------------------------------------------
# Generator rules
# ---------------------------------------------------------------------------
def test_off_hours_login_rules():
    specs = propose_for(_anomaly())
    actions = {spec.action_type for spec in specs}
    assert actions == {"disable_user", "force_password_reset"}
    assert all(spec.target == "alice" for spec in specs)
    assert {spec.risk_level for spec in specs} == {"critical", "high"}


def test_process_rules_include_host_isolation():
    specs = propose_for(
        _anomaly(
            anomaly_type="unusual_process_execution",
            entity_type="process",
            entity_key="mimikatz.exe",
            severity="high",
            evidence={"hostname": "ws-02"},
        )
    )
    by_action = {spec.action_type: spec for spec in specs}
    assert set(by_action) == {"kill_process", "isolate_host"}
    assert by_action["kill_process"].target == "mimikatz.exe"
    assert by_action["isolate_host"].target == "ws-02"


def test_transfer_rules_block_destination_and_isolate_source():
    specs = propose_for(
        _anomaly(
            anomaly_type="abnormal_data_transfer",
            entity_type="network_flow",
            entity_key="10.0.0.7->198.51.100.40",
            severity="critical",
            evidence={"dst_ip": "198.51.100.40", "src_ip": "10.0.0.7", "hostname": "ws-03"},
        )
    )
    targets = {spec.action_type: spec.target for spec in specs}
    assert targets["block_destination"] == "198.51.100.40"
    assert targets["isolate_host"] == "ws-03"


def test_unknown_type_falls_back_to_investigation():
    specs = propose_for(
        _anomaly(anomaly_type="brand_new_rule", entity_type="host", entity_key="srv-01")
    )
    assert [spec.action_type for spec in specs] == ["investigate_entity"]
    assert specs[0].risk_level == "low"


def test_generator_is_deterministic():
    anomaly = _anomaly(anomaly_type="abnormal_data_transfer", entity_key="a->b")
    first = propose_for(anomaly)
    second = propose_for(anomaly)
    assert first == second


# ---------------------------------------------------------------------------
# Engine integration
# ---------------------------------------------------------------------------
def test_engine_creates_pending_proposals_for_every_anomaly(seeded_db, db):
    anomalies = list(db.scalars(select(Anomaly)))
    proposals = list(db.scalars(select(ProposedAction)))

    assert anomalies, "The seed must produce anomalies."
    assert proposals, "Every anomaly must produce at least one proposal."
    assert all(proposal.status == "pending" for proposal in proposals)
    assert all(proposal.risk_level in {"low", "medium", "high", "critical"} for proposal in proposals)
    assert all(proposal.description for proposal in proposals)

    covered = {proposal.anomaly_id for proposal in proposals}
    assert covered == {anomaly.id for anomaly in anomalies}

    keys = [proposal.dedupe_key for proposal in proposals]
    assert len(keys) == len(set(keys))


def test_repeat_engine_run_keeps_decisions_and_creates_no_duplicates(client, seeded_db, db):
    proposal = db.scalar(select(ProposedAction).order_by(ProposedAction.id))
    assert proposal is not None

    response = client.post(
        f"/api/proposals/{proposal.id}/approve",
        headers={"X-Analyst": "jaisun"},
    )
    assert response.status_code == 200

    before = db.scalar(select(func.count()).select_from(ProposedAction))
    assert client.post("/api/engine/run").status_code == 200

    db.expire_all()
    after = db.scalar(select(func.count()).select_from(ProposedAction))
    assert before == after, "A rescan must not duplicate proposals."

    refreshed = db.get(ProposedAction, proposal.id)
    assert refreshed.status == "approved"
    assert refreshed.decided_by == "jaisun"


# ---------------------------------------------------------------------------
# Listing and detail
# ---------------------------------------------------------------------------
def test_list_filters_by_status_and_anomaly(client, seeded_db):
    all_pending = client.get("/api/proposals").json()
    assert all_pending
    assert all(item["status"] == "pending" for item in all_pending)

    anomaly_id = all_pending[0]["anomaly_id"]
    filtered = client.get("/api/proposals", params={"anomaly_id": anomaly_id}).json()
    assert filtered
    assert all(item["anomaly_id"] == anomaly_id for item in filtered)

    approved = client.get("/api/proposals", params={"status": "approved"}).json()
    assert approved == []

    assert client.get("/api/proposals", params={"status": "nonsense"}).status_code == 422


def test_proposal_detail_has_audit_and_unknown_id_is_404(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))
    response = client.get(f"/api/proposals/{proposal_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["proposal"]["id"] == proposal_id
    assert len(body["audit"]) == 1
    assert body["audit"][0]["to_status"] == "pending"
    assert body["audit"][0]["actor"] == "engine"

    assert client.get("/api/proposals/999999").status_code == 404
    assert client.get("/api/proposals/999999/audit").status_code == 404


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------
def test_approve_sets_actor_and_writes_audit_row(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))
    response = client.post(
        f"/api/proposals/{proposal_id}/approve",
        json={"note": "Confirmed with the user."},
        headers={"X-Analyst": "murari"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "approved"
    assert body["decided_by"] == "murari"
    assert body["decided_at"] is not None
    assert body["note"] == "Confirmed with the user."

    audit = client.get(f"/api/proposals/{proposal_id}/audit").json()
    assert [row["to_status"] for row in audit] == ["pending", "approved"]
    assert audit[-1]["from_status"] == "pending"
    assert audit[-1]["actor"] == "murari"
    assert audit[-1]["note"] == "Confirmed with the user."


def test_actor_defaults_to_analyst(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))
    body = client.post(f"/api/proposals/{proposal_id}/approve").json()
    assert body["decided_by"] == "analyst"


def test_reject_requires_a_note(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))

    assert client.post(f"/api/proposals/{proposal_id}/reject", json={}).status_code == 422
    assert (
        client.post(f"/api/proposals/{proposal_id}/reject", json={"note": "   "}).status_code
        == 422
    )
    assert (
        client.post(f"/api/proposals/{proposal_id}/reject", json={"note": "Known test account."})
        .status_code
        == 200
    )

    db.expire_all()
    proposal = db.get(ProposedAction, proposal_id)
    assert proposal.status == "rejected"
    audit = client.get(f"/api/proposals/{proposal_id}/audit").json()
    assert audit[-1]["to_status"] == "rejected"
    assert audit[-1]["note"] == "Known test account."


def test_second_decision_returns_409(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))

    assert client.post(f"/api/proposals/{proposal_id}/approve").status_code == 200

    again = client.post(f"/api/proposals/{proposal_id}/approve")
    assert again.status_code == 409
    assert "already decided" in again.json()["detail"]

    rejected = client.post(
        f"/api/proposals/{proposal_id}/reject", json={"note": "Changed my mind."}
    )
    assert rejected.status_code == 409

    audit = client.get(f"/api/proposals/{proposal_id}/audit").json()
    assert len(audit) == 2, "A refused decision must not append an audit row."


def test_bulk_approve_is_atomic(client, seeded_db, db):
    ids = list(db.scalars(select(ProposedAction.id).order_by(ProposedAction.id).limit(3)))
    assert len(ids) == 3

    response = client.post(
        "/api/proposals/bulk-approve",
        json={"proposal_ids": ids, "note": "Approved as a batch."},
        headers={"X-Analyst": "jaisun"},
    )
    assert response.status_code == 200
    assert response.json()["approved"] == 3

    db.expire_all()
    for proposal_id in ids:
        proposal = db.get(ProposedAction, proposal_id)
        assert proposal.status == "approved"
        assert proposal.decided_by == "jaisun"
        audit = client.get(f"/api/proposals/{proposal_id}/audit").json()
        assert [row["to_status"] for row in audit] == ["pending", "approved"]

    # One already-decided id makes the whole batch fail without side effects.
    extra = db.scalar(
        select(ProposedAction.id).where(ProposedAction.status == "pending").limit(1)
    )
    if extra is not None:
        conflict = client.post(
            "/api/proposals/bulk-approve", json={"proposal_ids": [extra, ids[0]]}
        )
        assert conflict.status_code == 409

        db.expire_all()
        assert db.get(ProposedAction, extra).status == "pending"


def test_bulk_approve_unknown_id_is_404(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))
    response = client.post(
        "/api/proposals/bulk-approve", json={"proposal_ids": [proposal_id, 999999]}
    )
    assert response.status_code == 404

    db.expire_all()
    assert db.get(ProposedAction, proposal_id).status == "pending"


# ---------------------------------------------------------------------------
# Global audit activity
# ---------------------------------------------------------------------------
def test_recent_activity_is_newest_first(client, seeded_db, db):
    proposal_id = db.scalar(select(ProposedAction.id))
    client.post(f"/api/proposals/{proposal_id}/approve", headers={"X-Analyst": "jaisun"})

    rows = client.get("/api/audit/recent").json()
    assert len(rows) >= 2
    assert rows[0]["proposal_id"] == proposal_id
    assert rows[0]["to_status"] == "approved"
    assert rows[0]["actor"] == "jaisun"

    timestamps = [row["created_at"] for row in rows]
    assert timestamps == sorted(timestamps, reverse=True)

    limited = client.get("/api/audit/recent", params={"limit": 1}).json()
    assert len(limited) == 1
