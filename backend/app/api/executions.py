"""Execution API: run approved actions and read what happened.

POST /api/proposals/{id}/execute   run one approved proposal (exactly once)
GET  /api/proposals/{id}/execution the stored result and the audit rows
GET  /api/executions               recent executions, newest first

Execution is always a separate step from approval. Nothing here touches a
real host, account or firewall: the executor is simulated. See
``app/execution.py``.
"""

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config
from ..database import get_db
from ..execution import ActionExecutor, default_executor, execute_proposal, execution_audit, execution_for
from ..models import ActionExecution, ProposedAction
from ..schemas import (
    ExecuteIn,
    ExecutionAuditOut,
    ExecutionOut,
    ExecutionResultOut,
    ProposalExecutionOut,
)

router = APIRouter(prefix="/api", tags=["execution"])


def get_actor(x_analyst: str | None = Header(default=None, alias="X-Analyst")) -> str:
    """Analyst label for this request, defaulting to 'analyst'."""
    actor = (x_analyst or "").strip()
    return actor or "analyst"


def get_executor() -> ActionExecutor:
    """FastAPI dependency for the executor, so tests can replace it."""
    return default_executor()


@router.post("/proposals/{proposal_id}/execute", response_model=ExecutionResultOut)
def execute(
    proposal_id: int,
    payload: ExecuteIn | None = None,
    actor: str = Depends(get_actor),
    executor: ActionExecutor = Depends(get_executor),
    db: Session = Depends(get_db),
) -> ExecutionResultOut:
    """Run one approved proposal.

    * 409 when the proposal is not approved (or was rejected).
    * 200 with ``already_executed: true`` and the stored result when it has
      already run. The action is never run a second time.
    * 500 when the executor failed. The failed row and its audit rows are
      stored, and the proposal is not marked as done.
    """
    dry_run = payload.dry_run if payload else None
    row, already = execute_proposal(db, proposal_id, actor, dry_run, executor)
    return ExecutionResultOut(
        **ExecutionOut.model_validate(row).model_dump(),
        already_executed=already,
    )


@router.get("/proposals/{proposal_id}/execution", response_model=ProposalExecutionOut)
def get_execution(proposal_id: int, db: Session = Depends(get_db)) -> ProposalExecutionOut:
    """Return the execution state of one proposal and its audit rows."""
    proposal = db.get(ProposedAction, proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail="Proposal not found")

    row = execution_for(db, proposal_id)
    return ProposalExecutionOut(
        proposal_id=proposal_id,
        proposal_status=proposal.status,
        executed=row is not None,
        dry_run_default=bool(config.EXECUTION_DRY_RUN),
        execution=ExecutionOut.model_validate(row) if row is not None else None,
        audit=[
            ExecutionAuditOut.model_validate(audit)
            for audit in execution_audit(db, proposal_id)
        ],
    )


@router.get("/executions", response_model=list[ExecutionOut])
def list_executions(
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[ActionExecution]:
    """Return recent executions, newest first."""
    return list(
        db.scalars(
            select(ActionExecution)
            .order_by(ActionExecution.created_at.desc(), ActionExecution.id.desc())
            .limit(limit)
        )
    )
