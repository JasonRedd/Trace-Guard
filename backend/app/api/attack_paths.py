"""Attack path read API.

GET /api/attack-paths       - every path, highest risk first, with a summary
GET /api/attack-paths/{id}  - one path with its ordered steps

The JSON is flat so the Flutter timeline can draw it directly. Both routes
need a signed-in user and only read the caller's organisation.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context
from ..database import get_db
from ..models import AttackPath, AttackPathStep
from ..schemas import AttackPathDetailOut, AttackPathStepOut, AttackPathSummaryOut

router = APIRouter(prefix="/api", tags=["attack-paths"])


def _step_out(row: AttackPathStep) -> AttackPathStepOut:
    return AttackPathStepOut(
        step_order=row.step_order,
        anomaly_id=row.anomaly_id,
        anomaly_type=row.anomaly_type,
        technique_id=row.technique_id,
        technique_name=row.technique_name,
        entity_type=row.entity_type,
        entity_key=row.entity_key,
        occurred_at=row.occurred_at,
    )


def _summary(row: AttackPath, steps: list[AttackPathStep]) -> AttackPathSummaryOut:
    return AttackPathSummaryOut(
        id=row.id,
        path_key=row.path_key,
        title=row.title,
        status=row.status,
        severity=row.severity,
        risk_score=row.risk_score,
        hostname=row.hostname,
        start_time=row.start_time,
        end_time=row.end_time,
        step_count=row.step_count,
        techniques=[step.technique_id for step in steps],
        entities=[f"{step.entity_type}:{step.entity_key}" for step in steps],
    )


@router.get("/attack-paths", response_model=list[AttackPathSummaryOut])
def list_attack_paths(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[AttackPathSummaryOut]:
    """Return every linked path of the caller's organisation, highest risk first."""
    paths = list(
        db.scalars(
            select(AttackPath)
            .where(AttackPath.org_id == auth.org.id)
            .order_by(AttackPath.risk_score.desc())
        )
    )
    summaries: list[AttackPathSummaryOut] = []
    for path in paths:
        steps = list(
            db.scalars(
                select(AttackPathStep)
                .where(AttackPathStep.path_id == path.id)
                .order_by(AttackPathStep.step_order)
            )
        )
        summaries.append(_summary(path, steps))
    return summaries


@router.get("/attack-paths/{path_id}", response_model=AttackPathDetailOut)
def get_attack_path(
    path_id: int,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> AttackPathDetailOut:
    """Return one path with its steps in time order."""
    path = db.scalar(
        select(AttackPath).where(
            AttackPath.id == path_id, AttackPath.org_id == auth.org.id
        )
    )
    if path is None:
        raise HTTPException(status_code=404, detail="Attack path not found")

    steps = list(
        db.scalars(
            select(AttackPathStep)
            .where(AttackPathStep.path_id == path.id)
            .order_by(AttackPathStep.step_order)
        )
    )
    summary = _summary(path, steps)
    return AttackPathDetailOut(**summary.model_dump(), steps=[_step_out(s) for s in steps])
