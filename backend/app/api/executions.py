"""Execution API: run approved actions and read what happened.

POST /api/proposals/{id}/execute   run one approved proposal (exactly once)
GET  /api/proposals/{id}/execution the stored result and the audit rows
GET  /api/executions               recent executions, newest first

Execution is always a separate step from approval. Nothing here touches a
real host, account or firewall: the executor is simulated. See
``app/execution.py``. Every route is scoped to the caller's organisation;
another organisation's proposal returns 404.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config
from ..auth import AuthContext, get_auth_context, require_role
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


def get_executor() -> ActionExecutor:
    """FastAPI dependency for the executor, so tests can replace it."""
    return default_executor()


def _org_proposal(db: Session, proposal_id: int, org_id: int) -> ProposedAction:
    proposal = db.scalar(
        select(ProposedAction).where(
            ProposedAction.id == proposal_id, ProposedAction.org_id == org_id
        )
    )
    if proposal is None:
        raise HTTPException(status_code=404, detail="Proposal not found")
    return proposal


@router.post("/proposals/{proposal_id}/execute", response_model=ExecutionResultOut)
def execute(
    proposal_id: int,
    payload: ExecuteIn | None = None,
    auth: AuthContext = Depends(require_role("analyst", "run actions")),
    executor: ActionExecutor = Depends(get_executor),
    db: Session = Depends(get_db),
) -> ExecutionResultOut:
    """Run one approved proposal.

    * 404 when the proposal does not exist in the caller's organisation.
    * 409 when the proposal is not approved (or was rejected).
    * 200 with ``already_executed: true`` and the stored result when it has
      already run. The action is never run a second time.
    * 500 when the executor failed. The failed row and its audit rows are
      stored, and the proposal is not marked as done.
    """
    dry_run = payload.dry_run if payload else None
    row, already = execute_proposal(
        db, proposal_id, auth.user.email, auth.org.id, dry_run, executor
    )
    return ExecutionResultOut(
        **ExecutionOut.model_validate(row).model_dump(),
        already_executed=already,
    )


@router.get("/proposals/{proposal_id}/execution", response_model=ProposalExecutionOut)
def get_execution(
    proposal_id: int,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> ProposalExecutionOut:
    """Return the execution state of one proposal and its audit rows."""
    proposal = _org_proposal(db, proposal_id, auth.org.id)

    row = execution_for(db, proposal_id, auth.org.id)
    return ProposalExecutionOut(
        proposal_id=proposal_id,
        proposal_status=proposal.status,
        executed=row is not None,
        dry_run_default=bool(config.EXECUTION_DRY_RUN),
        execution=ExecutionOut.model_validate(row) if row is not None else None,
        audit=[
            ExecutionAuditOut.model_validate(audit)
            for audit in execution_audit(db, proposal_id, auth.org.id)
        ],
    )


@router.get("/executions", response_model=list[ExecutionOut])
def list_executions(
    limit: int = Query(default=20, ge=1, le=200),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[ActionExecution]:
    """Return recent executions of the caller's organisation, newest first."""
    return list(
        db.scalars(
            select(ActionExecution)
            .where(ActionExecution.org_id == auth.org.id)
            .order_by(ActionExecution.created_at.desc(), ActionExecution.id.desc())
            .limit(limit)
        )
    )
