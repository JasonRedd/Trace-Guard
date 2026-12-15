"""Footprint read API.

GET /api/footprints           - entity list with known/new edge counts
GET /api/footprints/{entity}  - one entity, known edges against new edges

The JSON is deliberately flat so the Flutter screen can draw it directly.
Both routes need a signed-in user and only read the caller's organisation.
"""

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context
from ..database import get_db
from ..engine.footprint import KNOWN_EDGE_MIN_OBSERVATIONS
from ..models import FootprintEdge
from ..schemas import FootprintDetailOut, FootprintEdgeOut, FootprintSummaryOut

router = APIRouter(prefix="/api", tags=["footprints"])


def _is_new(row: FootprintEdge) -> bool:
    return row.learned_count < KNOWN_EDGE_MIN_OBSERVATIONS and row.detection_count > 0


def _edge_out(row: FootprintEdge) -> FootprintEdgeOut:
    return FootprintEdgeOut(
        entity_type=row.entity_type,
        entity_key=row.entity_key,
        edge_kind=row.edge_kind,
        target=row.target,
        dst_port=row.dst_port,
        status="new" if _is_new(row) else "known",
        count=row.learned_count + row.detection_count,
        learned_count=row.learned_count,
        detection_count=row.detection_count,
        total_bytes=row.total_bytes,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
    )


@router.get("/footprints", response_model=list[FootprintSummaryOut])
def list_footprints(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[FootprintSummaryOut]:
    """Return every entity of the caller's org that has a footprint."""
    rows = list(
        db.scalars(select(FootprintEdge).where(FootprintEdge.org_id == auth.org.id))
    )
    grouped: dict[str, list[FootprintEdge]] = defaultdict(list)
    for row in rows:
        grouped[row.entity_key].append(row)

    summaries: list[FootprintSummaryOut] = []
    for entity_key, edges in grouped.items():
        types = {edge.entity_type for edge in edges}
        summaries.append(
            FootprintSummaryOut(
                entity_type=types.pop() if len(types) == 1 else "mixed",
                entity_key=entity_key,
                known_edges=sum(
                    1 for edge in edges if edge.learned_count >= KNOWN_EDGE_MIN_OBSERVATIONS
                ),
                new_edges=sum(1 for edge in edges if _is_new(edge)),
                total_edges=len(edges),
                last_seen=max(edge.last_seen for edge in edges),
            )
        )

    summaries.sort(key=lambda item: (-item.new_edges, -item.known_edges, item.entity_key))
    return summaries


@router.get("/footprints/{entity_key}", response_model=FootprintDetailOut)
def get_footprint(
    entity_key: str,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> FootprintDetailOut:
    """Return one entity footprint: its known edges and its new edges."""
    rows = list(
        db.scalars(
            select(FootprintEdge)
            .where(
                FootprintEdge.org_id == auth.org.id,
                FootprintEdge.entity_key == entity_key,
            )
            .order_by(FootprintEdge.edge_kind, FootprintEdge.target)
        )
    )
    if not rows:
        raise HTTPException(status_code=404, detail="Footprint not found")

    known = [_edge_out(row) for row in rows if not _is_new(row)]
    new = [_edge_out(row) for row in rows if _is_new(row)]
    types = {row.entity_type for row in rows}
    return FootprintDetailOut(
        entity_type=types.pop() if len(types) == 1 else "mixed",
        entity_key=entity_key,
        known_count=len(known),
        new_count=len(new),
        known_edges=known,
        new_edges=new,
    )
