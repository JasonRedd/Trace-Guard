"""Approval queue API: proposals, decisions and the audit trail.

Endpoints
---------
GET  /api/proposals                     list proposals (status, anomaly filters)
GET  /api/proposals/{id}                proposal plus its audit trail
GET  /api/proposals/{id}/audit          audit trail only
POST /api/proposals/{id}/approve        approve one pending proposal
POST /api/proposals/{id}/reject         reject one pending proposal (note required)
POST /api/proposals/bulk-approve        approve several pending proposals
GET  /api/audit/recent                  recent activity across all proposals

Every route needs a signed-in user. Reading needs the viewer role or higher;
deciding needs the analyst role or higher. The actor recorded on a decision or
an audit row is the email address of the signed-in user. Every query is
scoped to the caller's organisation; another organisation's proposal is 404.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context, require_role
from ..database import get_db
from ..execution import ActionExecutor, execute_proposal
from ..models import ProposalAudit, ProposedAction, utcnow
from .executions import get_executor
from ..schemas import (
    ApproveIn,
    BulkApproveIn,
    BulkApproveOut,
    ProposalAuditOut,
    ProposalDetailOut,
    ProposalOut,
    RejectIn,
)

router = APIRouter(prefix="/api", tags=["approvals"])

ALLOWED_STATUSES = {"pending", "approved", "rejected", "executed"}

_analyst = require_role("analyst", "approve, reject or run actions")


def _audit_rows(db, proposal_id, org_id):
    return list(
        db.scalars(
            select(ProposalAudit)
            .where(
                ProposalAudit.org_id == org_id,
                ProposalAudit.proposal_id == proposal_id,
            )
            .order_by(ProposalAudit.created_at, ProposalAudit.id)
        )
    )


def _org_proposal(db, proposal_id, org_id):
    proposal = db.scalar(
        select(ProposedAction).where(
            ProposedAction.id == proposal_id, ProposedAction.org_id == org_id
        )
    )
    if proposal is None:
        raise HTTPException(status_code=404, detail="Proposal not found")
    return proposal


@router.get("/proposals", response_model=list[ProposalOut])
def list_proposals(
    status: str = Query(default="pending", description="pending, approved, rejected, executed or all"),
    anomaly_id: int | None = Query(default=None, description="Only proposals for one anomaly"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[ProposedAction]:
    if status != "all" and status not in ALLOWED_STATUSES:
        raise HTTPException(
            status_code=422,
            detail=f"status must be one of {sorted(ALLOWED_STATUSES)} or 'all'.",
        )

    query = select(ProposedAction).where(ProposedAction.org_id == auth.org.id)
    if status != "all":
        query = query.where(ProposedAction.status == status)
    if anomaly_id is not None:
        query = query.where(ProposedAction.anomaly_id == anomaly_id)
    query = query.order_by(ProposedAction.created_at.desc(), ProposedAction.id.desc())
    query = query.offset(offset).limit(limit)
    return list(db.scalars(query))


@router.get("/proposals/{proposal_id}", response_model=ProposalDetailOut)
def get_proposal(proposal_id, auth=Depends(get_auth_context), db=Depends(get_db)):
    proposal = _org_proposal(db, proposal_id, auth.org.id)
    return ProposalDetailOut(
        proposal=ProposalOut.model_validate(proposal),
        audit=[ProposalAuditOut.model_validate(row) for row in _audit_rows(db, proposal_id, auth.org.id)],
    )


@router.get("/proposals/{proposal_id}/audit", response_model=list[ProposalAuditOut])
def get_proposal_audit(proposal_id, auth=Depends(get_auth_context), db=Depends(get_db)):
    _org_proposal(db, proposal_id, auth.org.id)
    return _audit_rows(db, proposal_id, auth.org.id)


@router.get("/audit/recent", response_model=list[ProposalAuditOut])
def recent_activity(limit=Query(default=50, ge=1, le=500), auth=Depends(get_auth_context), db=Depends(get_db)):
    return list(
        db.scalars(
            select(ProposalAudit)
            .where(ProposalAudit.org_id == auth.org.id)
            .order_by(ProposalAudit.created_at.desc(), ProposalAudit.id.desc())
            .limit(limit)
        )
    )


def _decide(db, proposal_id, new_status, actor, note, org_id):
    result = db.execute(
        update(ProposedAction)
        .where(
            ProposedAction.id == proposal_id,
            ProposedAction.org_id == org_id,
            ProposedAction.status == "pending",
        )
        .values(
            status=new_status,
            decided_by=actor,
            decided_at=utcnow(),
            note=note,
        )
    )
    if result.rowcount != 1:
        db.rollback()
        proposal = _org_proposal(db, proposal_id, org_id)
        raise HTTPException(
            status_code=409,
            detail=(
                f"Proposal {proposal_id} was already decided "
                f"(status '{proposal.status}')."
            ),
        )

    db.add(
        ProposalAudit(
            org_id=org_id,
            proposal_id=proposal_id,
            from_status="pending",
            to_status=new_status,
            actor=actor,
            note=note,
        )
    )
    db.commit()
    return _org_proposal(db, proposal_id, org_id)


@router.post("/proposals/bulk-approve", response_model=BulkApproveOut)
def bulk_approve(
    payload: BulkApproveIn,
    auth: AuthContext = Depends(_analyst),
    db: Session = Depends(get_db),
) -> BulkApproveOut:
    ids = list(dict.fromkeys(payload.proposal_ids))
    proposals = list(
        db.scalars(
            select(ProposedAction).where(
                ProposedAction.org_id == auth.org.id, ProposedAction.id.in_(ids)
            )
        )
    )
    found = {proposal.id: proposal for proposal in proposals}

    missing = [proposal_id for proposal_id in ids if proposal_id not in found]
    if missing:
        raise HTTPException(status_code=404, detail=f"Proposal(s) not found: {missing}")

    decided = [proposal.id for proposal in proposals if proposal.status != "pending"]
    if decided:
        raise HTTPException(
            status_code=409,
            detail=f"Proposal(s) already decided: {decided}.",
        )

    actor = auth.user.email
    now = utcnow()
    for proposal_id in ids:
        result = db.execute(
            update(ProposedAction)
            .where(
                ProposedAction.id == proposal_id,
                ProposedAction.org_id == auth.org.id,
                ProposedAction.status == "pending",
            )
            .values(
                status="approved",
                decided_by=actor,
                decided_at=now,
                note=payload.note,
            )
        )
        if result.rowcount != 1:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Proposal {proposal_id} was already decided.",
            )
        db.add(
            ProposalAudit(
                org_id=auth.org.id,
                proposal_id=proposal_id,
                from_status="pending",
                to_status="approved",
                actor=actor,
                note=payload.note,
            )
        )

    db.commit()
    return BulkApproveOut(approved=len(ids), proposal_ids=ids)


@router.post("/proposals/{proposal_id}/approve", response_model=ProposalOut)
def approve_proposal(
    proposal_id: int,
    payload: ApproveIn | None = None,
    auth: AuthContext = Depends(_analyst),
    executor: ActionExecutor = Depends(get_executor),
    db: Session = Depends(get_db),
) -> ProposedAction:
    note = payload.note if payload else None
    actor = auth.user.email
    proposal = _decide(db, proposal_id, "approved", actor, note, auth.org.id)

    if payload is not None and payload.execute:
        execute_proposal(
            db,
            proposal_id,
            actor,
            auth.org.id,
            payload.dry_run,
            executor,
            connector_id=payload.connector_id,
            actor_role=auth.user.role,
        )
        db.refresh(proposal)
    return proposal


@router.post("/proposals/{proposal_id}/reject", response_model=ProposalOut)
def reject_proposal(
    proposal_id: int,
    payload: RejectIn,
    auth: AuthContext = Depends(_analyst),
    db: Session = Depends(get_db),
) -> ProposedAction:
    return _decide(db, proposal_id, "rejected", auth.user.email, payload.note, auth.org.id)
