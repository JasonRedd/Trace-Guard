"""Execution of approved containment actions.

An approved proposal can be run with ``POST /api/proposals/{id}/execute``.
Execution is a separate, explicit step: approving a proposal never runs it,
so the analyst always sees the decision before anything happens.

Default executor and real connectors
------------------------------------
Without a ``connector_id`` the request uses :class:`SimulatedExecutor`
(``connectors/simulated.py``): it returns a clear, fixed result and changes
nothing real. With a ``connector_id`` it uses that organisation's connector
(``connectors/webhook.py`` or ``connectors/command.py``). A connector must
belong to the caller's organisation (else 404), must be enabled (else 409),
and an analyst may use it only when ``allow_analysts`` is on for it (else
403). Every connector result is stored with the execution and the audit rows,
including the connector id and name.

Dry run
-------
``config.EXECUTION_DRY_RUN`` (environment variable ``EXECUTION_DRY_RUN``,
default ``true``) decides the mode for the simulated executor when a request
does not ask for one. For a connector, a real request needs three opt-ins:
``EXECUTION_DRY_RUN`` is false, the connector's own ``dry_run`` is off, and
the request did not ask for ``dry_run: true``. In a dry run the connector
checks the request and returns the exact request it would send or run; it
sends and runs nothing. The full record and audit rows are still written.

Run once
--------
``ActionExecution.proposal_id`` is unique and the row is written before the
executor is called. That is the guard: a second request finds the stored row
and returns its result instead of running the action again. The status column
also records ``running``, ``succeeded`` or ``failed`` for display.
"""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from .auth import role_at_least
from .connectors import (
    ActionExecutor,
    ActionRequest,
    ActionResult,
    ExecutorError,
    build_connector,
    connector_dry_run,
)
from .connectors.simulated import SimulatedExecutor
from .models import (
    ActionExecution,
    Connector,
    ExecutionAudit,
    ProposalAudit,
    ProposedAction,
    utcnow,
)

RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"

__all__ = [
    "ActionExecutor",
    "ActionResult",
    "ExecutorError",
    "SimulatedExecutor",
    "RUNNING",
    "SUCCEEDED",
    "FAILED",
    "connector_dry_run",
    "default_executor",
    "resolve_dry_run",
    "execution_for",
    "execute_proposal",
    "execution_audit",
]


def default_executor() -> ActionExecutor:
    return SimulatedExecutor()


def resolve_dry_run(dry_run: bool | None) -> bool:
    if dry_run is None:
        return bool(config.EXECUTION_DRY_RUN)
    return bool(dry_run)


def _mode_label(real_connector: bool, dry_run: bool) -> str:
    if real_connector:
        return "dry run" if dry_run else "real run"
    return "dry run" if dry_run else "simulated run"


def _audit_rows(db: Session, proposal_id: int, org_id: int) -> list[ExecutionAudit]:
    return list(
        db.scalars(
            select(ExecutionAudit)
            .where(
                ExecutionAudit.org_id == org_id,
                ExecutionAudit.proposal_id == proposal_id,
            )
            .order_by(ExecutionAudit.created_at, ExecutionAudit.id)
        )
    )


def execution_for(db, proposal_id, org_id):
    return db.scalar(
        select(ActionExecution).where(
            ActionExecution.org_id == org_id,
            ActionExecution.proposal_id == proposal_id,
        )
    )


def _org_connector(db, connector_id, org_id):
    row = db.scalar(
        select(Connector).where(Connector.id == connector_id, Connector.org_id == org_id)
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Connector not found")
    return row


def _check_connector_usable(row, actor_role):
    if not row.enabled:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Connector '{row.name}' is disabled. Enable it before you run an "
                "action with it."
            ),
        )
    if not role_at_least(actor_role, "admin") and not row.allow_analysts:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Your role '{actor_role}' is not allowed to run actions through "
                f"connector '{row.name}'. Ask an owner or admin to allow analysts "
                "on this connector."
            ),
        )


def execute_proposal(db, proposal_id, actor, org_id, dry_run=None, executor=None, connector_id=None, actor_role="owner"):
    proposal = db.scalar(
        select(ProposedAction).where(
            ProposedAction.id == proposal_id, ProposedAction.org_id == org_id
        )
    )
    if proposal is None:
        raise HTTPException(status_code=404, detail="Proposal not found")

    stored = execution_for(db, proposal_id, org_id)
    if stored is not None:
        return stored, True

    if proposal.status != "approved":
        raise HTTPException(
            status_code=409,
            detail=(
                f"Proposal {proposal_id} is '{proposal.status}'. Approve it "
                "before you execute it."
            ),
        )

    connector_row = None
    if connector_id is not None:
        connector_row = _org_connector(db, connector_id, org_id)
        _check_connector_usable(connector_row, actor_role)
        executor = None
        mode = connector_dry_run(connector_row, dry_run)
    else:
        executor = executor or SimulatedExecutor()
        mode = resolve_dry_run(dry_run)

    real_connector = connector_row is not None
    label = _mode_label(real_connector, mode)
    executor_name = connector_row.name if connector_row is not None else executor.name
    started = utcnow()
    row = ActionExecution(
        org_id=org_id,
        proposal_id=proposal_id,
        action_type=proposal.action_type,
        target=proposal.target,
        connector_id=connector_row.id if connector_row is not None else None,
        connector_name=connector_row.name if connector_row is not None else None,
        connector_type=connector_row.type if connector_row is not None else None,
        approved_by=proposal.decided_by,
        executed_by=actor,
        dry_run=mode,
        status=RUNNING,
        success=False,
        message="",
        details={
            "executor": executor_name,
            "connector": connector_row.name if connector_row is not None else None,
            "connector_type": connector_row.type if connector_row is not None else "simulated",
            "dry_run": mode,
        },
        started_at=started,
    )

    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        existing = execution_for(db, proposal_id, org_id)
        if existing is None:
            raise
        return existing, True

    through = f" through connector '{connector_row.name}'" if connector_row is not None else ""
    db.add(
        ExecutionAudit(
            org_id=org_id,
            execution_id=row.id,
            proposal_id=proposal_id,
            action_type=row.action_type,
            target=row.target,
            connector_id=row.connector_id,
            connector_name=row.connector_name,
            event="started",
            actor=actor,
            approved_by=row.approved_by,
            dry_run=mode,
            success=None,
            message=f"Execution started by {actor} ({label}{through}).",
            error=None,
            created_at=started,
        )
    )

    error = None
    try:
        if connector_row is not None:
            connector = build_connector(connector_row)
            action_request = ActionRequest(
                action_type=proposal.action_type,
                target=proposal.target,
                proposal_id=proposal.id,
                anomaly_id=proposal.anomaly_id,
                org_id=org_id,
                actor=actor,
                approved_by=proposal.decided_by,
            )
            result = connector.run(action_request, mode)
        else:
            result = executor.execute(proposal.action_type, proposal.target, mode)
    except Exception as exc:
        error = str(exc) or exc.__class__.__name__
        result = ActionResult(success=False, message=error, details={"error": error})

    finished = utcnow()
    row.finished_at = finished
    row.success = bool(result.success) and error is None
    row.status = SUCCEEDED if row.success else FAILED
    row.message = result.message
    row.details = {
        **(result.details or {}),
        "executor": executor_name,
        "connector": connector_row.name if connector_row is not None else None,
        "connector_type": connector_row.type if connector_row is not None else "simulated",
        "dry_run": mode,
        "real": real_connector and not mode,
        "result_status": result.status,
        "done": list(result.done),
        "request": result.request,
        "response": result.response,
        "error": result.error,
        "duration_ms": result.duration_ms,
    }
    row.error = None if row.success else (error or result.error or result.message)

    db.add(
        ExecutionAudit(
            org_id=org_id,
            execution_id=row.id,
            proposal_id=proposal_id,
            action_type=row.action_type,
            target=row.target,
            connector_id=row.connector_id,
            connector_name=row.connector_name,
            event=SUCCEEDED if row.success else FAILED,
            actor=actor,
            approved_by=row.approved_by,
            dry_run=mode,
            success=row.success,
            message=row.message,
            error=row.error,
            created_at=finished,
        )
    )

    proposal.execution_status = row.status
    proposal.execution_message = row.message
    proposal.execution_dry_run = mode
    proposal.execution_at = finished

    if row.success:
        proposal.status = "executed"
        note_through = f" through connector '{connector_row.name}'" if connector_row is not None else ""
        db.add(
            ProposalAudit(
                org_id=org_id,
                proposal_id=proposal_id,
                from_status="approved",
                to_status="executed",
                actor=actor,
                note=f"Executed by {actor} ({label}{note_through}): {row.message}",
                created_at=finished,
            )
        )
    db.commit()
    db.refresh(row)

    if not row.success:
        raise HTTPException(
            status_code=500,
            detail=(
                f"Execution of proposal {proposal_id} failed: {row.error}. "
                "The proposal stays approved and is not marked as done."
            ),
        )
    return row, False


def execution_audit(db, proposal_id, org_id):
    return _audit_rows(db, proposal_id, org_id)
