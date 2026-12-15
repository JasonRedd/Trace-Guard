"""Incident report built from the current data.

The report is a read-only view. It reads the stored events, findings, attack
paths, proposals, decisions and executions, and writes nothing back.

Two shapes come from the same data:

* :func:`build_incident_report` returns one JSON-ready dict;
* :func:`render_markdown` turns that dict into a plain Markdown document.

Determinism
-----------
Every query has a total order (time, then id), and counts come from the same
rows that are listed. The same data therefore gives the same counts and the
same order. Only ``generated_at`` changes between two builds.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import config
from .models import (
    ActionExecution,
    Anomaly,
    AttackPath,
    AttackPathStep,
    ExecutionAudit,
    ProposalAudit,
    ProposedAction,
    SecurityEvent,
    utcnow,
)
from .schemas import AttackPathStepOut


def _iso(value: datetime | None) -> str | None:
    """Stable ISO time with a Z suffix for UTC values."""
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc)
    return value.isoformat().replace("+00:00", "Z")


def _naive(value: datetime | None) -> datetime:
    if value is None:
        return datetime.min
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _steps_by_path(db: Session, org_id: int) -> dict[int, list[AttackPathStep]]:
    grouped: dict[int, list[AttackPathStep]] = {}
    for step in db.scalars(
        select(AttackPathStep)
        .where(AttackPathStep.org_id == org_id)
        .order_by(AttackPathStep.path_id, AttackPathStep.step_order)
    ):
        grouped.setdefault(step.path_id, []).append(step)
    return grouped


def _execution_dict(row: ActionExecution) -> dict:
    return {
        "id": row.id,
        "proposal_id": row.proposal_id,
        "action_type": row.action_type,
        "target": row.target,
        "approved_by": row.approved_by,
        "executed_by": row.executed_by,
        "dry_run": row.dry_run,
        "status": row.status,
        "success": row.success,
        "message": row.message,
        "details": row.details or {},
        "error": row.error,
        "started_at": _iso(row.started_at),
        "finished_at": _iso(row.finished_at),
    }


def build_incident_report(db: Session, org_id: int) -> dict:
    """Build the whole incident report from the stored data of one org."""
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.org_id == org_id)
            .order_by(SecurityEvent.timestamp, SecurityEvent.id)
        )
    )
    anomalies = list(
        db.scalars(
            select(Anomaly)
            .where(Anomaly.org_id == org_id)
            .order_by(Anomaly.score.desc(), Anomaly.id)
        )
    )
    paths = list(
        db.scalars(
            select(AttackPath)
            .where(AttackPath.org_id == org_id)
            .order_by(AttackPath.risk_score.desc(), AttackPath.id)
        )
    )
    steps = _steps_by_path(db, org_id)
    proposals = list(
        db.scalars(
            select(ProposedAction)
            .where(ProposedAction.org_id == org_id)
            .order_by(ProposedAction.id)
        )
    )
    executions = list(
        db.scalars(
            select(ActionExecution)
            .where(ActionExecution.org_id == org_id)
            .order_by(ActionExecution.created_at, ActionExecution.id)
        )
    )
    proposal_audit = list(
        db.scalars(
            select(ProposalAudit)
            .where(ProposalAudit.org_id == org_id)
            .order_by(ProposalAudit.created_at, ProposalAudit.id)
        )
    )
    execution_audit = list(
        db.scalars(
            select(ExecutionAudit)
            .where(ExecutionAudit.org_id == org_id)
            .order_by(ExecutionAudit.created_at, ExecutionAudit.id)
        )
    )

    times = [event.timestamp for event in events]
    if not times:
        times = [
            moment
            for anomaly in anomalies
            for moment in (anomaly.window_start, anomaly.window_end)
            if moment is not None
        ]
    start_time = min(times, key=_naive) if times else None
    end_time = max(times, key=_naive) if times else None

    by_type = Counter(anomaly.anomaly_type for anomaly in anomalies)
    by_severity = Counter(anomaly.severity for anomaly in anomalies)

    decisions = Counter(proposal.status for proposal in proposals)
    succeeded = sum(1 for row in executions if row.status == "succeeded")
    failed = sum(1 for row in executions if row.status == "failed")
    dry_runs = sum(1 for row in executions if row.dry_run)

    path_items = []
    for path in paths:
        path_steps = steps.get(path.id, [])
        path_items.append(
            {
                "id": path.id,
                "path_key": path.path_key,
                "title": path.title,
                "status": path.status,
                "severity": path.severity,
                "risk_score": path.risk_score,
                "hostname": path.hostname,
                "start_time": _iso(path.start_time),
                "end_time": _iso(path.end_time),
                "step_count": path.step_count,
                "techniques": [step.technique_id for step in path_steps],
                "steps": [
                    AttackPathStepOut(
                        step_order=step.step_order,
                        anomaly_id=step.anomaly_id,
                        anomaly_type=step.anomaly_type,
                        technique_id=step.technique_id,
                        technique_name=step.technique_name,
                        entity_type=step.entity_type,
                        entity_key=step.entity_key,
                        occurred_at=step.occurred_at,
                    ).model_dump(mode="json")
                    for step in path_steps
                ],
            }
        )

    execution_by_proposal = {row.proposal_id: row for row in executions}
    proposal_items = []
    for proposal in proposals:
        execution = execution_by_proposal.get(proposal.id)
        proposal_items.append(
            {
                "id": proposal.id,
                "anomaly_id": proposal.anomaly_id,
                "action_type": proposal.action_type,
                "target": proposal.target,
                "description": proposal.description,
                "risk_level": proposal.risk_level,
                "status": proposal.status,
                "decided_by": proposal.decided_by,
                "decided_at": _iso(proposal.decided_at),
                "note": proposal.note,
                "created_at": _iso(proposal.created_at),
                "execution": _execution_dict(execution) if execution else None,
            }
        )

    # One audit trail in time order: proposal decisions and execution events.
    trail = [
        {
            "time": _iso(row.created_at),
            "kind": "proposal",
            "proposal_id": row.proposal_id,
            "actor": row.actor,
            "action": f"{row.from_status or 'new'} -> {row.to_status}",
            "detail": row.note,
            "_sort": (_naive(row.created_at), 0, row.id or 0),
        }
        for row in proposal_audit
    ]
    trail += [
        {
            "time": _iso(row.created_at),
            "kind": "execution",
            "proposal_id": row.proposal_id,
            "actor": row.actor,
            "action": row.event,
            "detail": row.message,
            "_sort": (_naive(row.created_at), 1, row.id or 0),
        }
        for row in execution_audit
    ]
    trail.sort(key=lambda item: item["_sort"])
    for item in trail:
        item.pop("_sort", None)

    highest = max((path.risk_score for path in paths), default=0)
    critical = by_severity.get("critical", 0)
    if not events and not anomalies:
        summary = (
            "No events and no findings are stored, so there is no incident to "
            "report yet."
        )
    else:
        summary = (
            f"TRACEGUARD scanned {len(events)} events and found {len(anomalies)} "
            f"anomalies ({critical} critical). It linked them into {len(paths)} "
            f"attack paths, the highest with a risk score of {highest:g}. "
            f"{len(proposals)} containment actions were proposed: "
            f"{decisions.get('approved', 0)} approved, "
            f"{decisions.get('rejected', 0)} rejected, "
            f"{decisions.get('executed', 0)} executed and "
            f"{decisions.get('pending', 0)} still pending. "
            f"{len(executions)} "
            f"{'execution' if len(executions) == 1 else 'executions'} ran "
            f"({succeeded} succeeded, "
            f"{failed} failed, {dry_runs} in dry-run mode). The executor is "
            "simulated, so no real host, account or firewall was changed."
        )

    return {
        "title": "TRACEGUARD incident report",
        "generated_at": _iso(utcnow()),
        "execution_dry_run_default": bool(config.EXECUTION_DRY_RUN),
        "executor": "simulated",
        "summary": summary,
        "time_range": {
            "start": _iso(start_time),
            "end": _iso(end_time),
            "events": len(events),
        },
        "counts": {
            "events": len(events),
            "anomalies": len(anomalies),
            "attack_paths": len(paths),
            "proposals": len(proposals),
            "executions": len(executions),
            "audit_rows": len(trail),
        },
        "decision_counts": {
            "pending": decisions.get("pending", 0),
            "approved": decisions.get("approved", 0),
            "rejected": decisions.get("rejected", 0),
            "executed": decisions.get("executed", 0),
        },
        "execution_counts": {
            "total": len(executions),
            "succeeded": succeeded,
            "failed": failed,
            "dry_run": dry_runs,
        },
        "anomalies": {
            "total": len(anomalies),
            "by_type": dict(sorted(by_type.items())),
            "by_severity": {
                level: by_severity.get(level, 0)
                for level in ("critical", "high", "medium", "low")
            },
            "items": [
                {
                    "id": anomaly.id,
                    "anomaly_type": anomaly.anomaly_type,
                    "severity": anomaly.severity,
                    "score": anomaly.score,
                    "entity_type": anomaly.entity_type,
                    "entity_key": anomaly.entity_key,
                    "reason": anomaly.reason,
                    "detected_at": _iso(anomaly.detected_at),
                    "window_start": _iso(anomaly.window_start),
                    "window_end": _iso(anomaly.window_end),
                }
                for anomaly in anomalies
            ],
        },
        "attack_paths": path_items,
        "proposals": proposal_items,
        "executions": [_execution_dict(row) for row in executions],
        "audit_trail": trail,
    }


def _cell(value: object) -> str:
    """One Markdown table cell: no newlines, no broken pipes."""
    text = "" if value is None else str(value)
    return text.replace("|", "/").replace("\n", " ").strip() or "-"


def render_markdown(report: dict) -> str:
    """Render the report dict as a readable Markdown document."""
    lines: list[str] = []
    add = lines.append

    add(f"# {report['title']}")
    add("")
    add(f"Generated: {report['generated_at']}")
    add(f"Executor: {report['executor']} (no real host, account or firewall is changed)")
    add(f"Dry run by default: {'yes' if report['execution_dry_run_default'] else 'no'}")
    add("")

    add("## Summary")
    add("")
    add(report["summary"])
    add("")

    time_range = report["time_range"]
    add("## Time range")
    add("")
    add(f"- Start: {time_range['start'] or '-'}")
    add(f"- End: {time_range['end'] or '-'}")
    add(f"- Events scanned: {time_range['events']}")
    add("")

    counts = report["counts"]
    decisions = report["decision_counts"]
    executions = report["execution_counts"]
    add("## Counts")
    add("")
    add("| Item | Count |")
    add("| --- | --- |")
    add(f"| Events | {counts['events']} |")
    add(f"| Anomalies | {counts['anomalies']} |")
    add(f"| Attack paths | {counts['attack_paths']} |")
    add(f"| Proposals | {counts['proposals']} |")
    add(f"| Executions | {counts['executions']} |")
    add(f"| Audit rows | {counts['audit_rows']} |")
    add("")
    add(
        "Decisions: "
        f"{decisions['pending']} pending, {decisions['approved']} approved, "
        f"{decisions['rejected']} rejected, {decisions['executed']} executed."
    )
    add("")
    add(
        "Executions: "
        f"{executions['total']} total, {executions['succeeded']} succeeded, "
        f"{executions['failed']} failed, {executions['dry_run']} dry run."
    )
    add("")

    add("## Anomalies")
    add("")
    add("By severity:")
    add("")
    add("| Severity | Count |")
    add("| --- | --- |")
    for level, count in report["anomalies"]["by_severity"].items():
        add(f"| {level} | {count} |")
    add("")
    if report["anomalies"]["by_type"]:
        add("By type:")
        add("")
        add("| Type | Count |")
        add("| --- | --- |")
        for kind, count in report["anomalies"]["by_type"].items():
            add(f"| {_cell(kind)} | {count} |")
        add("")
    if report["anomalies"]["items"]:
        add("Findings, highest score first:")
        add("")
        add("| Score | Severity | Type | Entity | Reason |")
        add("| --- | --- | --- | --- | --- |")
        for item in report["anomalies"]["items"]:
            add(
                f"| {item['score']:g} | {_cell(item['severity'])} | "
                f"{_cell(item['anomaly_type'])} | "
                f"{_cell(item['entity_type'])}:{_cell(item['entity_key'])} | "
                f"{_cell(item['reason'])} |"
            )
        add("")

    add("## Attack paths")
    add("")
    if not report["attack_paths"]:
        add("No attack paths were linked.")
        add("")
    for path in report["attack_paths"]:
        add(f"### {path['title']}")
        add("")
        add(
            f"- Risk score: {path['risk_score']:g} ({path['severity']})"
        )
        add(f"- Host: {path['hostname'] or '-'}")
        add(f"- Steps: {path['step_count']}")
        add(f"- Techniques: {', '.join(path['techniques']) or '-'}")
        add(f"- Time: {path['start_time']} to {path['end_time']}")
        add("")
        if path["steps"]:
            add("| Step | Time | Technique | Finding | Entity |")
            add("| --- | --- | --- | --- | --- |")
            for step in path["steps"]:
                add(
                    f"| {step['step_order']} | {_cell(step['occurred_at'])} | "
                    f"{_cell(step['technique_id'])} {_cell(step['technique_name'])} | "
                    f"{_cell(step['anomaly_type'])} | "
                    f"{_cell(step['entity_type'])}:{_cell(step['entity_key'])} |"
                )
            add("")

    add("## Proposals and decisions")
    add("")
    if not report["proposals"]:
        add("No proposals were made.")
        add("")
    else:
        add("| ID | Action | Target | Risk | Status | Decided by | Decision time | Execution |")
        add("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for proposal in report["proposals"]:
            execution = proposal["execution"]
            if execution is None:
                execution_text = "not run"
            else:
                execution_text = (
                    f"{execution['status']}"
                    f"{' (dry run)' if execution['dry_run'] else ''}"
                )
            add(
                f"| {proposal['id']} | {_cell(proposal['action_type'])} | "
                f"{_cell(proposal['target'])} | {_cell(proposal['risk_level'])} | "
                f"{_cell(proposal['status'])} | {_cell(proposal['decided_by'])} | "
                f"{_cell(proposal['decided_at'])} | {_cell(execution_text)} |"
            )
        add("")

    add("## Executions")
    add("")
    if not report["executions"]:
        add("No action was executed.")
        add("")
    else:
        add("| ID | Proposal | Action | Target | Mode | Result | Message |")
        add("| --- | --- | --- | --- | --- | --- | --- |")
        for execution in report["executions"]:
            add(
                f"| {execution['id']} | {execution['proposal_id']} | "
                f"{_cell(execution['action_type'])} | {_cell(execution['target'])} | "
                f"{'dry run' if execution['dry_run'] else 'simulated'} | "
                f"{_cell(execution['status'])} | {_cell(execution['message'])} |"
            )
        add("")

    add("## Audit trail")
    add("")
    add("| Time | Kind | Proposal | Actor | Action | Detail |")
    add("| --- | --- | --- | --- | --- | --- |")
    for item in report["audit_trail"]:
        add(
            f"| {_cell(item['time'])} | {_cell(item['kind'])} | "
            f"{item['proposal_id']} | {_cell(item['actor'])} | "
            f"{_cell(item['action'])} | {_cell(item['detail'])} |"
        )
    add("")
    add("_The audit rows are append-only. This report writes nothing._")
    return "\n".join(lines)
