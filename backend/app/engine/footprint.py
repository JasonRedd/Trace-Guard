"""Footprint Intelligence: learn the normal relationships of each entity.

A footprint is the set of normal relationships for one entity, learned from
the security events that are already stored. Three edge kinds are taken from
the data that exists:

  login_to_host       user -> hostname                  (security events)
  host_to_destination host -> "ip:port", bytes kept      (network flows)
  host_to_process     host -> process name               (security events)

Each edge is keyed by (entity, edge kind, target) and stores first seen, last
seen, count and total bytes.

Learning and detection
----------------------
The events are sorted by time and split: the first ``LEARNING_FRACTION`` of
them (70%) is the learning window, the rest is the detection window. An edge
is **known** when it appeared at least ``KNOWN_EDGE_MIN_OBSERVATIONS`` (3)
times in the learning window. An edge below that count that also appears in
the detection window is **new**.

Scoring
-------
* ``new_destination``     - a host talks to a destination it never used before.
                            The score rises with the bytes; a new destination
                            above 10 MB is the highest risk (critical).
* ``new_process_on_host`` - a host starts a process it never started before
                            (medium).
* ``new_login_pair``      - a user logs in to a host it never used before
                            (low), unless the user or the host also has a new
                            edge finding (medium).

A finding is raised once per edge, never once per event. The finding is saved
in the normal anomaly table, so the Milestone 2 proposal generator and
approval queue work without changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..models import FootprintEdge, NetworkFlow, SecurityEvent, utcnow
from .baseline import LOGIN_EVENT_TYPES, PROCESS_EVENT_TYPES
from .candidates import Candidate
from .scoring import clamp, format_bytes

# Tunable constants. The README quotes these values.
LEARNING_FRACTION = 0.7              # first 70% of events, in time order
KNOWN_EDGE_MIN_OBSERVATIONS = 3      # at least 3 learning-window sightings
LARGE_NEW_DESTINATION_BYTES = 10 * 1024 * 1024   # 10 MB

LOGIN_TO_HOST = "login_to_host"
HOST_TO_DESTINATION = "host_to_destination"
HOST_TO_PROCESS = "host_to_process"
EDGE_KINDS = (LOGIN_TO_HOST, HOST_TO_DESTINATION, HOST_TO_PROCESS)

# Maps an edge kind to the anomaly type that carries it to the analyst.
ANOMALY_TYPE_BY_KIND = {
    LOGIN_TO_HOST: "new_login_pair",
    HOST_TO_DESTINATION: "new_destination",
    HOST_TO_PROCESS: "new_process_on_host",
}


def _naive(value: datetime) -> datetime:
    """UTC datetime without tzinfo, so aware and naive values can be compared.

    SQLite returns naive datetimes and PostgreSQL returns aware ones. The
    window comparison must not depend on which database is in use.
    """
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


@dataclass
class Edge:
    """One relationship edge, before it is saved."""

    entity_type: str
    entity_key: str
    edge_kind: str
    target: str
    dst_port: int | None
    first_seen: datetime
    last_seen: datetime
    learned_count: int = 0
    detection_count: int = 0
    total_bytes: int = 0

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.entity_key, self.edge_kind, self.target)

    @property
    def count(self) -> int:
        return self.learned_count + self.detection_count

    @property
    def is_known(self) -> bool:
        return self.learned_count >= KNOWN_EDGE_MIN_OBSERVATIONS

    @property
    def is_new(self) -> bool:
        """Below the learning threshold, but seen in the detection window."""
        return not self.is_known and self.detection_count > 0


def learning_cutoff(events: list[SecurityEvent]) -> datetime | None:
    """Return the last timestamp of the learning window."""
    if not events:
        return None
    ordered = sorted(events, key=lambda event: _naive(event.timestamp))
    index = min(len(ordered) - 1, int(len(ordered) * LEARNING_FRACTION))
    return ordered[index].timestamp


def _touch(
    edges: dict[tuple[str, str, str], Edge],
    *,
    entity_type: str,
    entity_key: str,
    edge_kind: str,
    target: str,
    dst_port: int | None,
    when: datetime,
    in_learning: bool,
    total_bytes: int = 0,
) -> None:
    """Add one observation to an edge, creating the edge on first use."""
    key = (entity_key, edge_kind, target)
    edge = edges.get(key)
    if edge is None:
        edge = Edge(
            entity_type=entity_type,
            entity_key=entity_key,
            edge_kind=edge_kind,
            target=target,
            dst_port=dst_port,
            first_seen=when,
            last_seen=when,
        )
        edges[key] = edge
    elif _naive(when) > _naive(edge.last_seen):
        edge.last_seen = when
    if _naive(when) < _naive(edge.first_seen):
        edge.first_seen = when
    if in_learning:
        edge.learned_count += 1
    else:
        edge.detection_count += 1
    edge.total_bytes += total_bytes


def collect_edges(
    events: list[SecurityEvent],
    flows: list[NetworkFlow] | None = None,
    cutoff: datetime | None = None,
) -> dict[tuple[str, str, str], Edge]:
    """Build all footprint edges from stored events and network flows.

    Login pairs and process edges come from events. Destination edges come
    from network flows, because only the flow row keeps the destination port.
    ``cutoff`` is the last timestamp of the learning window; when it is not
    given it is computed from the event list.
    """
    if cutoff is None:
        computed = learning_cutoff(events)
        cutoff_value = None if computed is None else _naive(computed)
    else:
        cutoff_value = _naive(cutoff)

    def in_learning(when: datetime) -> bool:
        return cutoff_value is None or _naive(when) <= cutoff_value

    edges: dict[tuple[str, str, str], Edge] = {}
    for event in events:
        when = event.timestamp
        host = event.hostname or event.src_ip

        # 1. User logs in to a host.
        if event.username and host and event.event_type in LOGIN_EVENT_TYPES:
            _touch(
                edges,
                entity_type="user",
                entity_key=event.username,
                edge_kind=LOGIN_TO_HOST,
                target=host,
                dst_port=None,
                when=when,
                in_learning=in_learning(when),
            )

        # 2. Host executes a process.
        if event.process_name and host and event.event_type in PROCESS_EVENT_TYPES:
            _touch(
                edges,
                entity_type="host",
                entity_key=host,
                edge_kind=HOST_TO_PROCESS,
                target=event.process_name,
                dst_port=None,
                when=when,
                in_learning=in_learning(when),
            )

    # 3. Host sends data to a destination. The port is part of the target.
    for flow in flows or []:
        host = flow.asset.hostname if flow.asset else flow.src_ip
        if not host:
            continue
        target = f"{flow.dst_ip}:{flow.dst_port}" if flow.dst_port else flow.dst_ip
        _touch(
            edges,
            entity_type="host",
            entity_key=host,
            edge_kind=HOST_TO_DESTINATION,
            target=target,
            dst_port=flow.dst_port,
            when=flow.timestamp,
            in_learning=in_learning(flow.timestamp),
            total_bytes=flow.total_bytes,
        )
    return edges


def sync_edges(
    db: Session, edges: dict[tuple[str, str, str], Edge], org_id: int
) -> None:
    """Replace the stored edge rows of one org with the current set."""
    db.execute(delete(FootprintEdge).where(FootprintEdge.org_id == org_id))
    now = utcnow()
    for edge in edges.values():
        db.add(
            FootprintEdge(
                org_id=org_id,
                entity_type=edge.entity_type,
                entity_key=edge.entity_key,
                edge_kind=edge.edge_kind,
                target=edge.target,
                dst_port=edge.dst_port,
                first_seen=edge.first_seen,
                last_seen=edge.last_seen,
                learned_count=edge.learned_count,
                detection_count=edge.detection_count,
                total_bytes=edge.total_bytes,
                updated_at=now,
            )
        )
    db.flush()


def _destination_score(total_bytes: int) -> float:
    """Highest risk for a large transfer to a brand-new destination."""
    if total_bytes >= LARGE_NEW_DESTINATION_BYTES:
        return 95.0
    share = total_bytes / LARGE_NEW_DESTINATION_BYTES
    return round(clamp(55.0 + 40.0 * share, 0, 100), 1)


def _candidate(edge: Edge, elevated_entities: set[str]) -> Candidate:
    """Turn one new edge into an anomaly candidate."""
    anomaly_type = ANOMALY_TYPE_BY_KIND[edge.edge_kind]
    cutoff_note = (
        f"seen {edge.learned_count} times in the learning window, "
        f"below the known-edge threshold of {KNOWN_EDGE_MIN_OBSERVATIONS}"
    )

    if edge.edge_kind == HOST_TO_DESTINATION:
        score = _destination_score(edge.total_bytes)
        reason = (
            f"Host '{edge.entity_key}' reached the new destination "
            f"{edge.target} ({format_bytes(edge.total_bytes)} transferred). "
            f"The edge was {cutoff_note} and first appeared in the detection "
            "window."
        )
    elif edge.edge_kind == HOST_TO_PROCESS:
        score = 50.0
        reason = (
            f"Host '{edge.entity_key}' started the new process "
            f"'{edge.target}'. The edge was {cutoff_note} and first appeared "
            "in the detection window."
        )
    else:
        elevated = (
            edge.entity_key in elevated_entities or edge.target in elevated_entities
        )
        score = 55.0 if elevated else 30.0
        reason = (
            f"User '{edge.entity_key}' logged in to host '{edge.target}' for "
            f"the first time. The pair was {cutoff_note} and first appeared in "
            "the detection window."
        )
        if elevated:
            reason += " The user or host also has another new-edge finding."

    return Candidate(
        entity_type=edge.entity_type,
        entity_key=edge.entity_key,
        anomaly_type=anomaly_type,
        score=score,
        reason=reason,
        evidence={
            "edge_kind": edge.edge_kind,
            "target": edge.target,
            "dst_ip": edge.target.split(":")[0],
            "dst_port": edge.dst_port,
            "hostname": (
                edge.target
                if edge.edge_kind == LOGIN_TO_HOST
                else edge.entity_key if edge.entity_type == "host" else None
            ),
            "process": edge.target if edge.edge_kind == HOST_TO_PROCESS else None,
            "first_seen": edge.first_seen.isoformat(),
            "last_seen": edge.last_seen.isoformat(),
            "learned_count": edge.learned_count,
            "detection_count": edge.detection_count,
            "total_observations": edge.count,
            "total_bytes": edge.total_bytes,
            "total_bytes_human": format_bytes(edge.total_bytes),
            "known_edge_threshold": KNOWN_EDGE_MIN_OBSERVATIONS,
            "threshold": (
                f"known when seen >= {KNOWN_EDGE_MIN_OBSERVATIONS} times in "
                "the learning window; otherwise new in the detection window"
            ),
        },
        event_id=None,
        window_start=edge.first_seen,
        window_end=edge.last_seen,
        # One finding per edge, so a repeat run updates the same anomaly row.
        dedupe_override=(
            f"footprint:{edge.edge_kind}:{edge.entity_key}:{edge.target}"
        ),
    )


def detect_new_edges(
    edges: dict[tuple[str, str, str], Edge],
) -> list[Candidate]:
    """Raise one finding for each edge that is new in the detection window."""
    new_edges = [edge for edge in edges.values() if edge.is_new]
    if not new_edges:
        return []

    # A login pair is elevated when its user or its host has another finding.
    elevated = {
        edge.entity_key
        for edge in new_edges
        if edge.edge_kind != LOGIN_TO_HOST
    }
    elevated.update(
        edge.target for edge in new_edges if edge.edge_kind != LOGIN_TO_HOST
    )

    ordered = sorted(new_edges, key=lambda e: (e.edge_kind, e.entity_key, e.target))
    return [_candidate(edge, elevated) for edge in ordered]


def run_footprint(
    db: Session,
    events: list[SecurityEvent],
    flows: list[NetworkFlow] | None = None,
    org_id: int = 0,
) -> tuple[dict[tuple[str, str, str], Edge], list[Candidate]]:
    """Rebuild the stored footprint of one org and return its new-edge findings."""
    edges = collect_edges(events, flows)
    sync_edges(db, edges, org_id)
    return edges, detect_new_edges(edges)
