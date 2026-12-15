"""Event ingest.

This module turns the normalized JSON event from the API into database rows:
it upserts the asset and the activity user inside one organisation, stores
the security event, and creates a network flow row when network data is
present.

``POST /api/ingest`` is not a session route. A collector sends an ingest API
key in the ``X-API-Key`` header, and every stored row is stamped with the
organisation that owns the key.
"""

from datetime import datetime, timezone
from typing import Sequence

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import get_ingest_org
from .database import get_db
from .models import ActivityUser, Asset, NetworkFlow, Organisation, SecurityEvent
from .schemas import EventIn, IngestResult

router = APIRouter(prefix="/api", tags=["ingest"])


def _as_utc(value: datetime) -> datetime:
    """Return a timezone-aware UTC datetime.

    Naive input is treated as UTC so the demo data and Docker logs agree.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _upsert_user(
    db: Session, org_id: int, username: str | None, seen_at: datetime
) -> ActivityUser | None:
    if not username:
        return None
    user = db.scalar(
        select(ActivityUser).where(
            ActivityUser.org_id == org_id, ActivityUser.username == username
        )
    )
    if user is None:
        user = ActivityUser(
            org_id=org_id, username=username, first_seen=seen_at, last_seen=seen_at
        )
        db.add(user)
        db.flush()
    elif seen_at > _as_utc(user.last_seen):
        user.last_seen = seen_at
    return user


def _upsert_asset(
    db: Session,
    org_id: int,
    hostname: str | None,
    ip: str | None,
    os_name: str | None,
    seen_at: datetime,
) -> Asset | None:
    """Find or create an asset by hostname, then by IP address, inside one org."""
    asset = None
    if hostname:
        asset = db.scalar(
            select(Asset).where(Asset.org_id == org_id, Asset.hostname == hostname)
        )
    if asset is None and ip:
        asset = db.scalar(
            select(Asset).where(Asset.org_id == org_id, Asset.ip_address == ip)
        )
    if asset is None:
        label = hostname or ip
        if not label:
            return None
        asset = Asset(
            org_id=org_id,
            hostname=label,
            ip_address=ip,
            os=os_name,
            first_seen=seen_at,
            last_seen=seen_at,
        )
        db.add(asset)
        db.flush()
    else:
        if ip and not asset.ip_address:
            asset.ip_address = ip
        if os_name and not asset.os:
            asset.os = os_name
        if seen_at > _as_utc(asset.last_seen):
            asset.last_seen = seen_at
    return asset


def ingest_event(db: Session, event: EventIn, org_id: int) -> SecurityEvent:
    """Store one normalized event and its related entities for one org.

    The caller controls the transaction (commit/rollback).
    """
    when = _as_utc(event.timestamp)
    asset_ref = event.asset
    user = _upsert_user(db, org_id, event.user, when)
    asset = _upsert_asset(
        db,
        org_id,
        hostname=asset_ref.hostname if asset_ref else None,
        ip=(asset_ref.ip if asset_ref else None)
        or (event.network.src_ip if event.network else None),
        os_name=asset_ref.os if asset_ref else None,
        seen_at=when,
    )

    network = event.network
    record = SecurityEvent(
        org_id=org_id,
        event_type=event.event_type,
        timestamp=when,
        source=event.source,
        username=event.user,
        hostname=asset_ref.hostname if asset_ref else (asset.hostname if asset else None),
        src_ip=network.src_ip if network else (asset_ref.ip if asset_ref else None),
        dst_ip=network.dst_ip if network else None,
        process_name=event.process.name if event.process else None,
        command_line=event.process.command_line if event.process else None,
        bytes_out=network.bytes_out if network else 0,
        bytes_in=network.bytes_in if network else 0,
        raw=event.raw,
    )
    db.add(record)
    db.flush()

    # Every event with network details also becomes a flow row. The engine
    # treats the src->dst pair as one network-flow entity.
    if network is not None:
        db.add(
            NetworkFlow(
                org_id=org_id,
                event_id=record.id,
                timestamp=when,
                src_ip=network.src_ip,
                dst_ip=network.dst_ip,
                dst_port=network.dst_port,
                protocol=network.protocol,
                bytes_out=network.bytes_out,
                bytes_in=network.bytes_in,
                total_bytes=network.bytes_out + network.bytes_in,
                asset_id=asset.id if asset else None,
                user_id=user.id if user else None,
            )
        )
    return record


def store_events(db: Session, events: Sequence[EventIn], org_id: int) -> list[int]:
    """Store a batch of events for one org in one transaction."""
    ids: list[int] = []
    try:
        for event in events:
            ids.append(ingest_event(db, event, org_id).id)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return ids


@router.post("/ingest", response_model=IngestResult, status_code=201)
def ingest(
    payload: EventIn | list[EventIn],
    org: Organisation = Depends(get_ingest_org),
    db: Session = Depends(get_db),
) -> IngestResult:
    """Accept one event or a list of events for the organisation of the key.

    Authenticate with ``X-API-Key: <ingest key>``. Both JSON shapes are valid::

        {"event_type": "login", ...}
        [{"event_type": "login", ...}, {"event_type": "network_flow", ...}]
    """
    events = payload if isinstance(payload, list) else [payload]
    if not events:
        raise HTTPException(status_code=422, detail="Send at least one event.")
    event_ids = store_events(db, events, org.id)
    return IngestResult(accepted=len(events), stored=len(event_ids), event_ids=event_ids)
