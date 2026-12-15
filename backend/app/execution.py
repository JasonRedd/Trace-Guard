"""Execution of approved containment actions.

An approved proposal can be run with ``POST /api/proposals/{id}/execute``.
Execution is a separate, explicit step: approving a proposal never runs it,
so the analyst always sees the decision before anything happens.

Why the executor is simulated
-----------------------------
TRACEGUARD is a teaching and demonstration project. It has no agent on a real
host and no credentials for a real directory or firewall. :class:`SimulatedExecutor`
therefore returns a clear, fixed result per action type and changes nothing
outside the database. The interface is small on purpose: a real executor would
implement the same two methods and could be dropped in later.

Dry run
-------
``config.EXECUTION_DRY_RUN`` (environment variable ``EXECUTION_DRY_RUN``,
default ``true``) decides the mode when a request does not ask for one. A dry
run still writes the full record and audit rows, so the analyst can see what
the action would do.

Run once
--------
``ActionExecution.proposal_id`` is unique and the row is written before the
executor is called. That is the guard: a second request finds the stored row
and returns its result instead of running the action again. The status column
also records ``running``, ``succeeded`` or ``failed`` for display.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from .models import (
    ActionExecution,
    ExecutionAudit,
    ProposalAudit,
    ProposedAction,
    utcnow,
)

# Execution states.
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"


class ExecutorError(RuntimeError):
    """Raised by an executor when an action cannot be carried out."""


@dataclass(frozen=True)
class ActionResult:
    """What one simulated action did."""

    success: bool
    message: str
    details: dict = field(default_factory=dict)


class ActionExecutor(ABC):
    """Small interface for running one containment action.

    ``execute`` must not raise for a normal failure: return
    ``ActionResult(success=False, message=...)``. Raise :class:`ExecutorError`
    (or any exception) only for an unexpected problem; the caller records that
    as a failed execution with the error text.
    """

    name: str = "executor"

    @abstractmethod
    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult:
        """Run one action and return its result."""

    def describe(self) -> dict:
        """A short description for the API and the report."""
        return {"name": self.name, "simulated": True}


class SimulatedExecutor(ActionExecutor):
    """The only executor in this milestone. It touches nothing real."""

    name = "simulated"

    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult:
        """Return a fixed, readable result for each supported action type."""
        mode = "dry run" if dry_run else "simulated run"
        handlers: dict[str, tuple[str, list[str]]] = {
            "isolate_host": (
                f"Host {target} isolated from the network ({mode}).",
                [
                    f"disable network interfaces on {target}",
                    f"drop existing sessions on {target}",
                    f"keep an out-of-band management channel on {target}",
                ],
            ),
            "disable_user": (
                f"User {target} disabled and active sessions revoked ({mode}).",
                [
                    f"set account {target} to disabled",
                    f"revoke tokens and sessions for {target}",
                    f"notify the owner of {target}",
                ],
            ),
            "block_destination": (
                f"Outbound traffic to {target} blocked ({mode}).",
                [
                    f"add a deny rule for {target} on the egress firewall",
                    f"keep a log entry for traffic to {target}",
                ],
            ),
            "kill_process": (
                f"Process {target} stopped on the affected host ({mode}).",
                [
                    f"send a stop signal to {target}",
                    f"record the image path of {target}",
                ],
            ),
            "force_password_reset": (
                f"Password reset forced for {target} ({mode}).",
                [
                    f"expire the password of {target}",
                    f"require a new password at next logon for {target}",
                ],
            ),
            "investigate_entity": (
                f"Investigation opened for {target} ({mode}).",
                [
                    f"create a review task for {target}",
                    f"attach the related findings to the task for {target}",
                ],
            ),
        }
        handler = handlers.get(action_type)
        if handler is None:
            raise ExecutorError(
                f"The simulated executor has no handler for action type "
                f"'{action_type}'."
            )

        message, steps = handler
        return ActionResult(
            success=True,
            message=message,
            details={
                "executor": self.name,
                "simulated": True,
                "dry_run": dry_run,
                "action_type": action_type,
                "target": target,
                "steps": steps,
                "changed_real_system": False,
            },
        )


def default_executor() -> ActionExecutor:
    """The executor the API uses. Tests override this dependency."""
    return SimulatedExecutor()


def resolve_dry_run(dry_run: bool | None) -> bool:
    """The requested mode, or the configured default when none is given."""
    if dry_run is None:
        return bool(config.EXECUTION_DRY_RUN)
    return bool(dry_run)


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


def execution_for(
    db: Session, proposal_id: int, org_id: int
) -> ActionExecution | None:
    """The stored execution of one proposal of one org, if it has run."""
    return db.scalar(
        select(ActionExecution).where(
            ActionExecution.org_id == org_id,
            ActionExecution.proposal_id == proposal_id,
        )
    )


def execute_proposal(
    db: Session,
    proposal_id: int,
    actor: str,
    org_id: int,
    dry_run: bool | None = None,
    executor: ActionExecutor | None = None,
) -> tuple[ActionExecution, bool]:
    """Run one approved proposal exactly once.

    Returns ``(row, already_executed)``. A second request returns the stored
    result with ``already_executed=True`` and does not call the executor.

    Errors:
      404 - no such proposal
      409 - the proposal is not approved yet (or was rejected)
      500 - the executor failed; the failed row is stored first
    """
    # Another organisation's proposal is reported as missing (404).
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

    executor = executor or SimulatedExecutor()
    mode = resolve_dry_run(dry_run)
    started = utcnow()
    row = ActionExecution(
        org_id=org_id,
        proposal_id=proposal_id,
        action_type=proposal.action_type,
        target=proposal.target,
        approved_by=proposal.decided_by,
        executed_by=actor,
        dry_run=mode,
        status=RUNNING,
        success=False,
        message="",
        details={"executor": executor.name, "dry_run": mode},
        started_at=started,
    )

    try:
        # The unique constraint on proposal_id is the second guard, for two
        # requests that arrive at the same time.
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        existing = execution_for(db, proposal_id, org_id)
        if existing is None:
            raise
        return existing, True

    db.add(
        ExecutionAudit(
            org_id=org_id,
            execution_id=row.id,
            proposal_id=proposal_id,
            action_type=row.action_type,
            target=row.target,
            event="started",
            actor=actor,
            approved_by=row.approved_by,
            dry_run=mode,
            success=None,
            message=f"Execution started by {actor} ({'dry run' if mode else 'simulated run'}).",
            created_at=started,
        )
    )

    error: str | None = None
    try:
        result = executor.execute(proposal.action_type, proposal.target, mode)
    except Exception as exc:  # noqa: BLE001 - every failure must be recorded
        error = str(exc) or exc.__class__.__name__
        result = ActionResult(success=False, message=error, details={"error": error})

    finished = utcnow()
    row.finished_at = finished
    row.success = bool(result.success) and error is None
    row.status = SUCCEEDED if row.success else FAILED
    row.message = result.message
    row.details = {
        **(result.details or {}),
        "executor": executor.name,
        "dry_run": mode,
    }
    row.error = None if row.success else (error or result.message)

    db.add(
        ExecutionAudit(
            org_id=org_id,
            execution_id=row.id,
            proposal_id=proposal_id,
            action_type=row.action_type,
            target=row.target,
            event=SUCCEEDED if row.success else FAILED,
            actor=actor,
            approved_by=row.approved_by,
            dry_run=mode,
            success=row.success,
            message=row.message,
            created_at=finished,
        )
    )

    proposal.execution_status = row.status
    proposal.execution_message = row.message
    proposal.execution_dry_run = mode
    proposal.execution_at = finished

    if row.success:
        # The proposal moves to 'executed' with its own audit row, so the
        # decision trail stays complete.
        proposal.status = "executed"
        db.add(
            ProposalAudit(
                org_id=org_id,
                proposal_id=proposal_id,
                from_status="approved",
                to_status="executed",
                actor=actor,
                note=(
                    f"Executed by {actor} ({'dry run' if mode else 'simulated run'}): "
                    f"{row.message}"
                ),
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


def execution_audit(db: Session, proposal_id: int, org_id: int) -> list[ExecutionAudit]:
    """The immutable audit rows of one proposal's execution."""
    return _audit_rows(db, proposal_id, org_id)
