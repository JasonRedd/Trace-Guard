"""Ingest API key management (admin and owner).

GET    /api/ingest-keys         keys of the caller's organisation
POST   /api/ingest-keys         create a key; the full key is shown once
DELETE /api/ingest-keys/{id}    revoke a key

An ingest key is not a session. It is sent in the ``X-API-Key`` header of
``POST /api/ingest``, and it may only add events to its own organisation.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import AuthContext, require_role
from ..database import get_db
from ..models import IngestApiKey, utcnow
from ..schemas import IngestKeyCreatedOut, IngestKeyIn, IngestKeyOut
from ..security import generate_token, hash_token

router = APIRouter(prefix="/api/ingest-keys", tags=["ingest-keys"])

_admin = require_role("admin", "manage ingest API keys")


@router.get("", response_model=list[IngestKeyOut])
def list_ingest_keys(
    auth: AuthContext = Depends(_admin), db: Session = Depends(get_db)
) -> list[IngestApiKey]:
    """Every ingest key of the caller's organisation, including revoked ones."""
    return list(
        db.scalars(
            select(IngestApiKey)
            .where(IngestApiKey.org_id == auth.org.id)
            .order_by(IngestApiKey.created_at.desc(), IngestApiKey.id.desc())
        )
    )


@router.post("", response_model=IngestKeyCreatedOut, status_code=201)
def create_ingest_key(
    payload: IngestKeyIn,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> IngestKeyCreatedOut:
    """Create an ingest key. The full key is returned only in this response."""
    api_key = generate_token("tg_", 24)
    row = IngestApiKey(
        org_id=auth.org.id,
        name=payload.name,
        key_hash=hash_token(api_key),
        prefix=api_key[:10],
        created_at=utcnow(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return IngestKeyCreatedOut(
        **IngestKeyOut.model_validate(row).model_dump(), api_key=api_key
    )


@router.delete("/{key_id}", response_model=IngestKeyOut)
def revoke_ingest_key(
    key_id: int,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> IngestApiKey:
    """Revoke one key of the caller's organisation. Another org's id is 404."""
    row = db.scalar(
        select(IngestApiKey).where(
            IngestApiKey.id == key_id, IngestApiKey.org_id == auth.org.id
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Ingest key not found")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        db.commit()
        db.refresh(row)
    return row
