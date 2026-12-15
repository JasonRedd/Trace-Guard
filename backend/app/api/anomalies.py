"""Anomaly API endpoints.

GET /api/anomalies        - list with filters, highest score first
GET /api/anomalies/{id}   - one anomaly with evidence and source event

Both routes need a signed-in user and only read the caller's organisation.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context
from ..database import get_db
from ..models import Anomaly, SecurityEvent
from ..schemas import AnomalyDetailOut, AnomalyOut, EventOut

router = APIRouter(prefix="/api", tags=["anomalies"])

SEVERITIES = {"low", "medium", "high", "critical"}


@router.get("/anomalies", response_model=list[AnomalyOut])
def list_anomalies(
    severity: str | None = Query(default=None, description="low, medium, high or critical"),
    entity_type: str | None = Query(default=None, description="user, process or network_flow"),
    anomaly_type: str | None = Query(default=None),
    status: str = Query(default="open"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[Anomaly]:
    """Return scored anomalies of the caller's organisation, highest score first."""
    if severity and severity not in SEVERITIES:
        raise HTTPException(status_code=422, detail=f"severity must be one of {sorted(SEVERITIES)}")

    query = select(Anomaly).where(Anomaly.org_id == auth.org.id)
    if severity:
        query = query.where(Anomaly.severity == severity)
    if entity_type:
        query = query.where(Anomaly.entity_type == entity_type)
    if anomaly_type:
        query = query.where(Anomaly.anomaly_type == anomaly_type)
    if status:
        query = query.where(Anomaly.status == status)
    query = query.order_by(Anomaly.score.desc(), Anomaly.detected_at.desc())
    query = query.offset(offset).limit(limit)
    return list(db.scalars(query))


@router.get("/anomalies/{anomaly_id}", response_model=AnomalyDetailOut)
def get_anomaly(
    anomaly_id: int,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> AnomalyDetailOut:
    """Return one anomaly with its evidence and the event that triggered it."""
    anomaly = db.scalar(
        select(Anomaly).where(
            Anomaly.id == anomaly_id, Anomaly.org_id == auth.org.id
        )
    )
    if anomaly is None:
        raise HTTPException(status_code=404, detail="Anomaly not found")

    event = (
        db.scalar(
            select(SecurityEvent).where(
                SecurityEvent.id == anomaly.event_id,
                SecurityEvent.org_id == auth.org.id,
            )
        )
        if anomaly.event_id
        else None
    )
    related: list[SecurityEvent] = []

    # Some anomalies cover a burst or a bucket. Include those events so the
    # analyst can see the full picture behind the score.
    extra_ids = [
        event_id
        for event_id in anomaly.evidence.get("event_ids", [])
        if event is None or event_id != event.id
    ]
    if extra_ids:
        related = list(
            db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.org_id == auth.org.id,
                    SecurityEvent.id.in_(extra_ids),
                )
            )
        )

    return AnomalyDetailOut(
        anomaly=AnomalyOut.model_validate(anomaly),
        evidence=anomaly.evidence,
        event=EventOut.model_validate(event) if event else None,
        related_events=[EventOut.model_validate(e) for e in related],
    )
