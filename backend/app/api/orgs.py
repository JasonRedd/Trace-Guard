"""Organisation API.

GET    /api/org   the caller's organisation
PATCH  /api/org   rename or change the plan (owner only)
DELETE /api/org   delete the organisation and all of its data (owner only)

Deleting an organisation removes its users, sessions, keys, events, findings,
proposals, audit rows and executions. It cannot be undone.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context, require_role
from ..database import get_db
from ..models import (
    ActionExecution,
    ActivityUser,
    Anomaly,
    Asset,
    AttackPath,
    AttackPathStep,
    BehaviourBaseline,
    ExecutionAudit,
    FootprintEdge,
    IngestApiKey,
    NetworkFlow,
    Organisation,
    ProposalAudit,
    ProposedAction,
    SecurityEvent,
    Session as UserSession,
    User,
    UserInvite,
)
from ..schemas import OrgOut, OrgUpdateIn

router = APIRouter(prefix="/api/org", tags=["organisation"])

PLANS = ("free", "team", "business", "enterprise")

# Children first, so foreign keys never block a delete.
_ORG_TABLES = (
    ExecutionAudit,
    ActionExecution,
    ProposalAudit,
    ProposedAction,
    AttackPathStep,
    AttackPath,
    Anomaly,
    BehaviourBaseline,
    FootprintEdge,
    NetworkFlow,
    SecurityEvent,
    Asset,
    ActivityUser,
    UserInvite,
    UserSession,
    IngestApiKey,
    User,
)


@router.get("", response_model=OrgOut)
def get_org(auth: AuthContext = Depends(get_auth_context)) -> Organisation:
    """The caller's own organisation."""
    return auth.org


@router.patch("", response_model=OrgOut)
def update_org(
    payload: OrgUpdateIn,
    auth: AuthContext = Depends(require_role("owner", "change the organisation or its plan")),
    db: Session = Depends(get_db),
) -> Organisation:
    """Rename the organisation or change its plan. Owner only."""
    org = auth.org
    if payload.name is not None:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="The organisation name cannot be empty.")
        org.name = name
    if payload.plan is not None:
        plan = payload.plan.strip().lower()
        if plan not in PLANS:
            raise HTTPException(
                status_code=400, detail=f"Plan must be one of: {', '.join(PLANS)}."
            )
        org.plan = plan
    db.commit()
    db.refresh(org)
    return org


@router.delete("")
def delete_org(
    auth: AuthContext = Depends(require_role("owner", "delete the organisation")),
    db: Session = Depends(get_db),
) -> dict:
    """Delete the caller's organisation and every row that belongs to it."""
    org_id = auth.org.id
    name = auth.org.name
    for model in _ORG_TABLES:
        db.execute(delete(model).where(model.org_id == org_id))
    db.execute(delete(Organisation).where(Organisation.id == org_id))
    db.commit()
    return {"detail": f"Organisation '{name}' and all of its data were deleted."}
