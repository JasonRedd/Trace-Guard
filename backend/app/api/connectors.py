"""Connector management API (admin and owner).

GET    /api/connectors                 list the connectors of the organisation
POST   /api/connectors                 create a webhook or command connector
PATCH  /api/connectors/{id}            change name, config, enabled, dry_run, allow_analysts
DELETE /api/connectors/{id}            delete a connector
POST   /api/connectors/{id}/test       test a connector (dry run unless real is on)
GET    /api/connectors/available       enabled connectors for the proposal chooser
                                       (every signed-in user, no config)

Secrets are write-only: a secret header value is accepted on create or
update, sealed in the database, and never returned in any response or log.
Another organisation's connector is a 404. A command connector cannot be
enabled by anyone except an owner.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context, require_role
from ..connectors import (
    ActionRequest,
    ActionResult,
    ConnectorConfigError,
    build_connector,
    connector_dry_run,
    normalise_config,
    public_config,
)
from ..database import get_db
from ..models import Connector, utcnow
from ..schemas import (
    AvailableConnectorOut,
    ConnectorCreateIn,
    ConnectorOut,
    ConnectorTestIn,
    ConnectorTestOut,
    ConnectorUpdateIn,
)

router = APIRouter(prefix="/api/connectors", tags=["connectors"])

_admin = require_role("admin", "manage connectors")


def _connector_out(row: Connector) -> ConnectorOut:
    return ConnectorOut(
        id=row.id,
        name=row.name,
        type=row.type,
        config=public_config(row),
        enabled=bool(row.enabled),
        dry_run=bool(row.dry_run),
        allow_analysts=bool(row.allow_analysts),
        created_by=row.created_by or "",
        created_at=row.created_at,
        updated_at=row.updated_at,
        last_tested_at=row.last_tested_at,
        last_test_success=row.last_test_success,
        last_test_message=row.last_test_message,
    )


def _org_connector(db: Session, org_id: int, connector_id: int) -> Connector:
    row = db.scalar(
        select(Connector).where(Connector.id == connector_id, Connector.org_id == org_id)
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Connector not found")
    return row


def _normalise(connector_type: str, config: dict | None, existing: dict | None = None) -> dict:
    try:
        return normalise_config(connector_type, config, existing)
    except ConnectorConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("", response_model=list[ConnectorOut])
def list_connectors(
    auth: AuthContext = Depends(_admin), db: Session = Depends(get_db)
) -> list[ConnectorOut]:
    rows = db.scalars(
        select(Connector)
        .where(Connector.org_id == auth.org.id)
        .order_by(Connector.created_at.desc(), Connector.id.desc())
    )
    return [_connector_out(row) for row in rows]


@router.get("/available", response_model=list[AvailableConnectorOut])
def available_connectors(
    auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> list[AvailableConnectorOut]:
    rows = db.scalars(
        select(Connector)
        .where(Connector.org_id == auth.org.id, Connector.enabled.is_(True))
        .order_by(Connector.name, Connector.id)
    )
    return [
        AvailableConnectorOut(
            id=row.id,
            name=row.name,
            type=row.type,
            dry_run=bool(row.dry_run),
            allow_analysts=bool(row.allow_analysts),
        )
        for row in rows
    ]


@router.post("", response_model=ConnectorOut, status_code=201)
def create_connector(
    payload: ConnectorCreateIn,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> ConnectorOut:
    connector_type = payload.type.strip().lower()
    if connector_type not in ("webhook", "command"):
        raise HTTPException(
            status_code=400, detail="Connector type must be one of: webhook, command."
        )
    if payload.enabled and connector_type == "command" and auth.user.role != "owner":
        raise HTTPException(
            status_code=403,
            detail=(
                "Only an owner can enable a command connector. Create it disabled "
                "and ask an owner to turn it on."
            ),
        )
    config = _normalise(connector_type, payload.config)
    now = utcnow()
    row = Connector(
        org_id=auth.org.id,
        type=connector_type,
        name=payload.name.strip(),
        config=config,
        enabled=bool(payload.enabled),
        dry_run=bool(payload.dry_run),
        allow_analysts=bool(payload.allow_analysts),
        created_by=auth.user.email,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _connector_out(row)


@router.patch("/{connector_id}", response_model=ConnectorOut)
def update_connector(
    connector_id: int,
    payload: ConnectorUpdateIn,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> ConnectorOut:
    row = _org_connector(db, auth.org.id, connector_id)

    if payload.config is not None:
        row.config = _normalise(row.type, payload.config, existing=row.config)
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.enabled is not None and payload.enabled != row.enabled:
        if payload.enabled and row.type == "command" and auth.user.role != "owner":
            raise HTTPException(
                status_code=403,
                detail=(
                    "Only an owner can enable a command connector. Ask an owner "
                    "to turn it on."
                ),
            )
        row.enabled = payload.enabled
    if payload.dry_run is not None:
        row.dry_run = payload.dry_run
    if payload.allow_analysts is not None:
        row.allow_analysts = payload.allow_analysts

    row.updated_at = utcnow()
    db.commit()
    db.refresh(row)
    return _connector_out(row)


@router.delete("/{connector_id}", response_model=ConnectorOut)
def delete_connector(
    connector_id: int,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> ConnectorOut:
    row = _org_connector(db, auth.org.id, connector_id)
    result = _connector_out(row)
    db.delete(row)
    db.commit()
    return result


@router.post("/{connector_id}/test", response_model=ConnectorTestOut)
def test_connector(
    connector_id: int,
    payload: ConnectorTestIn | None = None,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> ConnectorTestOut:
    row = _org_connector(db, auth.org.id, connector_id)
    requested = payload.dry_run if payload is not None else None
    mode = connector_dry_run(row, requested)
    if not row.enabled:
        mode = True

    request = ActionRequest(
        action_type="test",
        target="traceguard-test",
        proposal_id=0,
        anomaly_id=0,
        org_id=auth.org.id,
        actor=auth.user.email,
        approved_by=None,
    )
    try:
        result = build_connector(row).run(request, mode)
    except Exception as exc:
        error = str(exc) or exc.__class__.__name__
        result = ActionResult(success=False, message=error, error=error)
    tested_at = utcnow()

    row.last_tested_at = tested_at
    row.last_test_success = bool(result.success) and result.error is None
    row.last_test_message = result.message[:1000]
    row.updated_at = tested_at
    db.commit()
    db.refresh(row)

    return ConnectorTestOut(
        connector_id=row.id,
        name=row.name,
        type=row.type,
        dry_run=mode,
        status=result.status,
        success=bool(result.success) and result.error is None,
        message=result.message,
        done=list(result.done),
        request=result.request,
        response=result.response,
        error=result.error,
        duration_ms=result.duration_ms,
        tested_at=tested_at,
    )
