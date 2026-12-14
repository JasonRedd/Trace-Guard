"""Tests for Milestone 5: execution, its audit trail and the incident report.

Coverage:
  * one execution per approved proposal, and the stored result on a retry
  * the approval requirement (409 for pending or rejected proposals)
  * a failed run: failed row, failed audit row, proposal not marked as done
  * the execution audit rows and their fields
  * the execution read endpoints and their order
  * the dry-run default and an explicit simulated run
  * the approve-and-execute flag, off by default
  * report counts, order and the Markdown output
"""

import pytest
from sqlalchemy import func, select

from app import config
from app.api.executions import get_executor
from app.execution import ActionExecutor, ActionResult, ExecutorError, SimulatedExecutor
from app.main import app
from app.models import (
    ActionExecution,
    Anomaly,
    AttackPath,
    ExecutionAudit,
    ProposalAudit,
    ProposedAction,
)


class BoomExecutor(ActionExecutor):
    """Executor that always fails, to test the safe failure path."""

    name = "boom"

    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult:
        raise ExecutorError("simulated executor is not reachable")


@pytest.fixture(autouse=True)
def clear_overrides():
    """Never let a dependency override leak into another test."""
    yield
    app.dependency_overrides.clear()


def _first_proposal_id(db) -> int:
    proposal_id = db.scalar(select(ProposedAction.id).order_by(ProposedAction.id))
    assert proposal_id is not None
    return proposal_id


def _approve(client, proposal_id: int, **body) -> None:
    response = client.post(
        f"/api/proposals/{proposal_id}/approve",
        json=body or None,
        headers={"X-Analyst": "jaisun"},
    )
    assert response.status_code == 200


def _count(db, model) -> int:
    return db.scalar(select(func.count()).select_from(model))


# ---------------------------------------------------------------------------
# The executor itself
# ---------------------------------------------------------------------------
def test_simulated_executor_answers_each_action_type():
    executor = SimulatedExecutor()
    for action_type in (
        "isolate_host",
        "disable_user",
        "block_destination",
        "kill_process",
        "force_password_reset",
        "investigate_entity",
    ):
        result = executor.execute(action_type, "target-1", True)
        assert result.success is True
        assert "target-1" in result.message
        assert "dry run" in result.message
        assert result.details["changed_real_system"] is False
        assert result.details["action_type"] == action_type

    with pytest.raises(ExecutorError):
        executor.execute("no_such_action", "target-1", True)


def test_dry_run_is_on_by_default():
    assert config.EXECUTION_DRY_RUN is True


# ---------------------------------------------------------------------------
# One run per proposal
# ---------------------------------------------------------------------------
def test_execution_runs_once_and_returns_the_stored_result(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    _approve(client, proposal_id)

    first = client.post(f"/api/proposals/{proposal_id}/execute")
    assert first.status_code == 200
    body = first.json()
    assert body["already_executed"] is False
    assert body["status"] == "succeeded"
    assert body["success"] is True
    assert body["dry_run"] is True
    assert body["approved_by"] == "jaisun"
    assert body["executed_by"] == "analyst"
    assert body["message"]
    assert body["details"]["changed_real_system"] is False

    db.expire_all()
    assert _count(db, ActionExecution) == 1
    assert _count(db, ExecutionAudit) == 2

    proposal = db.get(ProposedAction, proposal_id)
    assert proposal.status == "executed"
    assert proposal.execution_status == "succeeded"
    assert proposal.execution_dry_run is True
    assert proposal.execution_at is not None

    # The guard: a second request returns the stored result and runs nothing.
    again = client.post(f"/api/proposals/{proposal_id}/execute")
    assert again.status_code == 200
    repeat = again.json()
    assert repeat["already_executed"] is True
    assert repeat["id"] == body["id"]
    assert repeat["message"] == body["message"]

    db.expire_all()
    assert _count(db, ActionExecution) == 1
    assert _count(db, ExecutionAudit) == 2

    audit = client.get(f"/api/proposals/{proposal_id}/audit").json()
    assert [row["to_status"] for row in audit] == ["pending", "approved", "executed"]


def test_execute_requires_an_approved_proposal(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)

    pending = client.post(f"/api/proposals/{proposal_id}/execute")
    assert pending.status_code == 409
    assert "Approve it" in pending.json()["detail"]
    db.expire_all()
    assert _count(db, ActionExecution) == 0

    rejected_id = db.scalar(
        select(ProposedAction.id)
        .where(ProposedAction.id != proposal_id)
        .order_by(ProposedAction.id)
    )
    assert rejected_id is not None
    assert (
        client.post(
            f"/api/proposals/{rejected_id}/reject", json={"note": "Known test account."}
        ).status_code
        == 200
    )
    rejected = client.post(f"/api/proposals/{rejected_id}/execute")
    assert rejected.status_code == 409
    db.expire_all()
    assert _count(db, ActionExecution) == 0


def test_unknown_proposal_is_404(client, seeded_db):
    assert client.post("/api/proposals/999999/execute").status_code == 404
    assert client.get("/api/proposals/999999/execution").status_code == 404


# ---------------------------------------------------------------------------
# Failures
# ---------------------------------------------------------------------------
def test_failed_execution_is_safe_and_visible(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    _approve(client, proposal_id)
    app.dependency_overrides[get_executor] = lambda: BoomExecutor()

    response = client.post(f"/api/proposals/{proposal_id}/execute")
    assert response.status_code == 500
    assert "not reachable" in response.json()["detail"]
    assert "not marked as done" in response.json()["detail"]

    db.expire_all()
    row = db.scalar(select(ActionExecution))
    assert row is not None
    assert row.status == "failed"
    assert row.success is False
    assert row.error and "not reachable" in row.error

    proposal = db.get(ProposedAction, proposal_id)
    assert proposal.status == "approved", "A failed action must not be marked as done."
    assert proposal.execution_status == "failed"
    assert "not reachable" in proposal.execution_message

    audit = client.get(f"/api/proposals/{proposal_id}/execution").json()["audit"]
    assert [item["event"] for item in audit] == ["started", "failed"]
    assert audit[-1]["success"] is False
    assert "not reachable" in audit[-1]["message"]

    # A retry returns the stored failure instead of running again.
    retry = client.post(f"/api/proposals/{proposal_id}/execute")
    assert retry.status_code == 200
    assert retry.json()["already_executed"] is True
    assert retry.json()["status"] == "failed"
    db.expire_all()
    assert _count(db, ActionExecution) == 1


# ---------------------------------------------------------------------------
# Audit rows and read endpoints
# ---------------------------------------------------------------------------
def test_execution_audit_rows_have_the_required_fields(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    proposal = db.get(ProposedAction, proposal_id)
    action_type, target = proposal.action_type, proposal.target
    _approve(client, proposal_id)
    assert client.post(f"/api/proposals/{proposal_id}/execute").status_code == 200

    body = client.get(f"/api/proposals/{proposal_id}/execution").json()
    assert body["proposal_id"] == proposal_id
    assert body["proposal_status"] == "executed"
    assert body["executed"] is True
    assert body["dry_run_default"] is True
    assert body["execution"]["action_type"] == action_type

    rows = body["audit"]
    assert len(rows) == 2
    assert rows[0]["event"] == "started"
    assert rows[-1]["event"] == "succeeded"
    for row in rows:
        assert row["proposal_id"] == proposal_id
        assert row["action_type"] == action_type
        assert row["target"] == target
        assert row["approved_by"] == "jaisun"
        assert row["dry_run"] is True
        assert row["created_at"]
    assert rows[-1]["message"] == body["execution"]["message"]


def test_executions_list_is_newest_first(client, seeded_db, db):
    ids = list(db.scalars(select(ProposedAction.id).order_by(ProposedAction.id).limit(2)))
    assert len(ids) == 2
    for proposal_id in ids:
        _approve(client, proposal_id)
        assert client.post(f"/api/proposals/{proposal_id}/execute").status_code == 200

    rows = client.get("/api/executions").json()
    assert len(rows) == 2
    assert [row["proposal_id"] for row in rows] == list(reversed(ids))

    limited = client.get("/api/executions", params={"limit": 1}).json()
    assert len(limited) == 1
    assert limited[0]["proposal_id"] == rows[0]["proposal_id"]


def test_explicit_simulated_run_overrides_the_default(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    _approve(client, proposal_id)

    body = client.post(
        f"/api/proposals/{proposal_id}/execute", json={"dry_run": False}
    ).json()
    assert body["dry_run"] is False
    assert "simulated run" in body["message"]

    execution = client.get(f"/api/proposals/{proposal_id}/execution").json()
    assert execution["execution"]["dry_run"] is False
    assert execution["audit"][-1]["dry_run"] is False


# ---------------------------------------------------------------------------
# Approval is still a separate step
# ---------------------------------------------------------------------------
def test_approve_does_not_execute_by_default(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    _approve(client, proposal_id)

    db.expire_all()
    assert _count(db, ActionExecution) == 0
    proposal = db.get(ProposedAction, proposal_id)
    assert proposal.status == "approved"
    assert proposal.execution_status is None

    state = client.get(f"/api/proposals/{proposal_id}/execution").json()
    assert state["executed"] is False
    assert state["execution"] is None
    assert state["audit"] == []


def test_approve_and_execute_flag_works_when_asked(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    body = client.post(
        f"/api/proposals/{proposal_id}/approve",
        json={"execute": True, "note": "Approved and run."},
        headers={"X-Analyst": "murari"},
    )
    assert body.status_code == 200
    assert body.json()["status"] == "executed"
    assert body.json()["execution_status"] == "succeeded"
    assert body.json()["decided_by"] == "murari"

    db.expire_all()
    row = db.scalar(select(ActionExecution).where(ActionExecution.proposal_id == proposal_id))
    assert row is not None
    assert row.executed_by == "murari"
    assert row.dry_run is True


# ---------------------------------------------------------------------------
# Incident report
# ---------------------------------------------------------------------------
def test_incident_report_counts_match_the_data(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    _approve(client, proposal_id)
    assert client.post(f"/api/proposals/{proposal_id}/execute").status_code == 200

    report = client.get("/api/reports/incident")
    assert report.status_code == 200
    body = report.json()

    db.expire_all()
    assert body["counts"]["anomalies"] == _count(db, Anomaly)
    assert body["counts"]["attack_paths"] == _count(db, AttackPath)
    assert body["counts"]["proposals"] == _count(db, ProposedAction)
    assert body["counts"]["executions"] == _count(db, ActionExecution)
    assert body["counts"]["audit_rows"] == _count(db, ProposalAudit) + _count(
        db, ExecutionAudit
    )

    assert sum(body["anomalies"]["by_severity"].values()) == body["counts"]["anomalies"]
    assert sum(body["anomalies"]["by_type"].values()) == body["counts"]["anomalies"]
    assert len(body["anomalies"]["items"]) == body["counts"]["anomalies"]

    assert body["decision_counts"]["executed"] == 1
    assert body["execution_counts"]["total"] == 1
    assert body["execution_counts"]["succeeded"] == 1
    assert body["execution_counts"]["dry_run"] == 1

    assert body["attack_paths"]
    assert all(path["steps"] for path in body["attack_paths"])
    assert body["proposals"]
    assert body["executions"][0]["success"] is True
    assert body["time_range"]["start"] <= body["time_range"]["end"]

    # Determinism: the same data gives the same report, apart from the time.
    second = client.get("/api/reports/incident").json()
    assert second["counts"] == body["counts"]
    assert second["audit_trail"] == body["audit_trail"]
    assert second["summary"] == body["summary"]

    times = [row["time"] for row in body["audit_trail"]]
    assert times == sorted(times)


def test_incident_report_markdown(client, seeded_db, db):
    proposal_id = _first_proposal_id(db)
    _approve(client, proposal_id)
    assert client.post(f"/api/proposals/{proposal_id}/execute").status_code == 200

    response = client.get("/api/reports/incident.md")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    text = response.text

    assert text.startswith("# TRACEGUARD incident report")
    for heading in (
        "## Summary",
        "## Time range",
        "## Counts",
        "## Anomalies",
        "## Attack paths",
        "## Proposals and decisions",
        "## Executions",
        "## Audit trail",
    ):
        assert heading in text
    assert "no real host, account or firewall is changed" in text
    assert "succeeded" in text
    assert "T1" in text  # a MITRE technique id from the attack paths


def test_incident_report_on_an_empty_database(client):
    body = client.get("/api/reports/incident").json()
    assert body["counts"]["events"] == 0
    assert body["counts"]["anomalies"] == 0
    assert body["counts"]["executions"] == 0
    assert body["attack_paths"] == []
    assert "no incident" in body["summary"]

    text = client.get("/api/reports/incident.md").text
    assert "# TRACEGUARD incident report" in text
