"""Tests for Milestone 4 Attack Path Intelligence.

Coverage:
  * the linking rule (shared host, and the shared-user fallback)
  * the MITRE ATT&CK technique mapping, including the mimikatz case
  * steps in time order
  * idempotent rebuilds that keep the path id and the analyst decision
  * one containment proposal per path, and none after a decision
  * the read endpoints and the engine run count
"""

from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy import func, select

from app.engine.attack_paths import findings_link, group_findings
from app.engine.techniques import FALLBACK_TECHNIQUE, technique_for
from app.models import AttackPath, AttackPathStep, Anomaly, ProposedAction


def _finding(**overrides) -> SimpleNamespace:
    values = {
        "anomaly_type": "off_hours_login",
        "entity_type": "user",
        "entity_key": "alice",
        "evidence": {"hostname": "ws-01"},
        "score": 40.0,
        "dedupe_key": "test:alice",
        "id": 1,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


# ---------------------------------------------------------------------------
# Linking rule
# ---------------------------------------------------------------------------
def test_findings_with_the_same_host_link():
    login = _finding(entity_type="user", entity_key="alice", evidence={"hostname": "ws-02"})
    process = _finding(
        anomaly_type="unusual_process_execution",
        entity_type="process",
        entity_key="cmd.exe",
        evidence={"hostname": "ws-02", "user": "bob"},
    )
    other_host = _finding(
        anomaly_type="new_destination",
        entity_type="host",
        entity_key="ws-03",
        evidence={"hostname": "ws-03"},
    )

    assert findings_link(login, process)
    assert not findings_link(login, other_host)


def test_findings_without_a_host_link_on_the_same_user():
    first = _finding(anomaly_type="off_hours_login", evidence={})
    second = _finding(
        anomaly_type="off_hours_login",
        entity_type="process",
        entity_key="cmd.exe",
        evidence={"user": "alice"},
    )
    assert findings_link(first, second)

    # The fallback also covers one side that has a host.
    with_host = _finding(evidence={"hostname": "ws-09", "user": "alice"})
    assert findings_link(with_host, second)

    # Two findings with different hosts stay apart, even for the same user.
    other_host = _finding(evidence={"hostname": "ws-04", "user": "alice"})
    assert not findings_link(with_host, other_host)


def test_grouping_is_time_ordered_and_takes_the_shared_host():
    late = _finding(
        anomaly_type="new_destination",
        entity_type="host",
        entity_key="ws-02",
        evidence={"hostname": "ws-02"},
        score=95.0,
        dedupe_key="late",
        id=2,
    )
    early = _finding(
        anomaly_type="unusual_process_execution",
        entity_type="process",
        entity_key="mimikatz.exe",
        evidence={"hostname": "ws-02"},
        score=60.0,
        dedupe_key="early",
        id=1,
    )
    late.window_start = None
    early.window_start = None
    late.detected_at = datetime(2026, 12, 7, 16, 20, tzinfo=timezone.utc)
    early.detected_at = datetime(2026, 12, 7, 14, 5, tzinfo=timezone.utc)

    groups = group_findings([late, early])
    assert len(groups) == 1
    assert [anomaly.dedupe_key for anomaly in groups[0].anomalies] == ["early", "late"]
    assert groups[0].host == "ws-02"
    assert groups[0].title == "Suspected data theft from ws-02"


# ---------------------------------------------------------------------------
# Technique mapping
# ---------------------------------------------------------------------------
def test_technique_table_maps_each_type():
    assert technique_for("off_hours_login")[0] == "T1078"
    assert technique_for("new_login_pair")[0] == "T1078"
    assert technique_for("new_destination")[0] == "T1041"
    assert technique_for("abnormal_data_transfer")[0] == "T1041"
    assert technique_for("new_process_on_host")[0] == "T1204"
    assert technique_for("unusual_process_execution", "code.exe")[0] == "T1059"
    assert technique_for("brand_new_rule") == FALLBACK_TECHNIQUE

    # A known credential tool is mapped to credential dumping instead.
    assert technique_for("unusual_process_execution", "mimikatz.exe")[0] == "T1003"
    assert technique_for("unusual_process_execution", "cmd.exe", {"process": "mimikatz.exe"})[0] == "T1003"


# ---------------------------------------------------------------------------
# Paths built by the engine
# ---------------------------------------------------------------------------
def test_seed_builds_one_path_per_host_in_time_order(seeded_db, db):
    paths = list(db.scalars(select(AttackPath).order_by(AttackPath.risk_score.desc())))
    assert len(paths) == 3

    by_host = {path.hostname: path for path in paths}
    assert set(by_host) == {"ws-01", "ws-02", "ws-03"}

    ws02 = by_host["ws-02"]
    assert ws02.step_count == 3
    assert ws02.title == "Suspected data theft from ws-02"
    assert ws02.status == "open"
    assert 0 < ws02.risk_score <= 100
    assert ws02.severity in {"low", "medium", "high", "critical"}
    assert ws02.start_time <= ws02.end_time

    steps = list(
        db.scalars(
            select(AttackPathStep)
            .where(AttackPathStep.path_id == ws02.id)
            .order_by(AttackPathStep.step_order)
        )
    )
    assert [step.step_order for step in steps] == [1, 2, 3]
    occurred = [step.occurred_at for step in steps]
    assert occurred == sorted(occurred), "Steps must be in time order."
    assert {step.technique_id for step in steps} == {"T1003", "T1041", "T1204"}
    assert all(step.anomaly_type and step.entity_key for step in steps)

    # The single carol transfer is still a path, so nothing is lost.
    assert by_host["ws-03"].step_count == 1
    assert by_host["ws-03"].title == "Suspected data theft from ws-03"


def test_path_steps_point_at_real_anomalies(seeded_db, db):
    steps = list(db.scalars(select(AttackPathStep)))
    anomaly_ids = set(db.scalars(select(Anomaly.id)))
    assert steps
    assert all(step.anomaly_id in anomaly_ids for step in steps)
    assert len(steps) == db.scalar(select(func.count()).select_from(Anomaly))


# ---------------------------------------------------------------------------
# One proposal per path
# ---------------------------------------------------------------------------
def test_one_path_proposal_per_path(seeded_db, db):
    paths = list(db.scalars(select(AttackPath)))
    proposals = list(db.scalars(select(ProposedAction)))

    for path in paths:
        mine = [p for p in proposals if p.dedupe_key.startswith(f"attack_path:{path.id}|")]
        assert len(mine) == 1, f"Path {path.id} must have one proposal."
        proposal = mine[0]
        assert proposal.status == "pending"
        assert proposal.action_type == "isolate_host"
        assert proposal.target == path.hostname
        assert path.title in proposal.description


# ---------------------------------------------------------------------------
# Idempotent rebuilds
# ---------------------------------------------------------------------------
def test_repeat_run_keeps_path_ids_decision_and_counts(client, seeded_db, db):
    path = db.scalar(select(AttackPath).where(AttackPath.hostname == "ws-02"))
    proposal = db.scalar(
        select(ProposedAction).where(
            ProposedAction.dedupe_key.like(f"attack_path:{path.id}|%")
        )
    )
    assert client.post(f"/api/proposals/{proposal.id}/approve").status_code == 200

    ids = sorted(db.scalars(select(AttackPath.id)))
    step_count = db.scalar(select(func.count()).select_from(AttackPathStep))
    proposal_count = db.scalar(select(func.count()).select_from(ProposedAction))

    body = client.post("/api/engine/run").json()
    assert body["attack_paths"] == len(ids)

    db.expire_all()
    assert sorted(db.scalars(select(AttackPath.id))) == ids
    assert db.scalar(select(func.count()).select_from(AttackPathStep)) == step_count
    assert db.scalar(select(func.count()).select_from(ProposedAction)) == proposal_count

    refreshed = db.get(ProposedAction, proposal.id)
    assert refreshed.status == "approved"
    assert db.get(AttackPath, path.id).status == "open"


# ---------------------------------------------------------------------------
# Read endpoints
# ---------------------------------------------------------------------------
def test_attack_path_list_and_detail(client, seeded_db):
    listing = client.get("/api/attack-paths")
    assert listing.status_code == 200
    body = listing.json()
    assert len(body) == 3

    scores = [item["risk_score"] for item in body]
    assert scores == sorted(scores, reverse=True)
    first = body[0]
    for field in ("id", "title", "status", "severity", "hostname", "start_time", "step_count"):
        assert first[field] not in (None, "")
    assert first["techniques"]
    assert first["entities"]

    detail = client.get(f"/api/attack-paths/{first['id']}")
    assert detail.status_code == 200
    data = detail.json()
    assert data["id"] == first["id"]
    assert data["step_count"] == len(data["steps"]) == len(data["techniques"])
    assert [step["step_order"] for step in data["steps"]] == list(
        range(1, len(data["steps"]) + 1)
    )
    for step in data["steps"]:
        assert step["technique_id"].startswith("T")
        assert step["technique_name"]
        assert step["entity_key"]
        assert step["occurred_at"]

    assert client.get("/api/attack-paths/999999").status_code == 404


def test_engine_endpoint_reports_path_count(client):
    body = client.post("/api/engine/run").json()
    assert body["attack_paths"] == 0
    assert body["anomalies_found"] == 0
