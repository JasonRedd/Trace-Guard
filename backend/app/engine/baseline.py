"""Baseline computation for the Behaviour Intelligence engine.

For each entity type we learn a small set of metrics:

  user          login_hour          - hour of day when the user logs in
                events_per_hour     - event count per active hour
  process       runs_per_hour       - process starts per active hour
  network_flow  flow_bytes          - total bytes per observed flow
                (entity key is "src_ip->dst_ip")

Baselines are rebuilt from the full stored event history on each engine run.
For a final-year project this is simple, repeatable and easy to explain.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import BehaviourBaseline, NetworkFlow, SecurityEvent, utcnow
from .scoring import mad, mean, median, std_dev, utc_hour
from .scoring import hour_bucket  # re-exported for readability


@dataclass
class MetricAccumulator:
    """Collects values for one (entity, metric) baseline."""

    values: list[float] = field(default_factory=list)


@dataclass
class BaselineResult:
    """Computed baselines plus lookup helpers for the scoring pass."""

    rows: list[BehaviourBaseline]
    by_key: dict[tuple[str, str, str], BehaviourBaseline]

    def get(self, entity_type: str, entity_key: str, metric: str) -> BehaviourBaseline | None:
        return self.by_key.get((entity_type, entity_key, metric))


LOGIN_EVENT_TYPES = {"login", "auth_login", "authentication", "sign_in"}
PROCESS_EVENT_TYPES = {"process_start", "process", "exec"}


def _build(accumulators: dict[tuple[str, str, str], MetricAccumulator], *, metric: str,
           entity_type: str, entity_key: str, value: float) -> None:
    key = (entity_type, entity_key, metric)
    accumulators.setdefault(key, MetricAccumulator()).values.append(value)


def _finalize(
    accumulators: dict[tuple[str, str, str], MetricAccumulator], org_id: int
) -> list[BehaviourBaseline]:
    rows: list[BehaviourBaseline] = []
    for (entity_type, entity_key, metric), acc in sorted(accumulators.items()):
        values = acc.values
        if not values:
            continue
        center = median(values)
        spread = mad(values, center)
        # Histogram helps an analyst see the learned pattern in the evidence.
        details: dict = {"histogram": {}}
        if metric == "login_hour":
            for value in values:
                h = str(int(value))
                details["histogram"][h] = details["histogram"].get(h, 0) + 1
        rows.append(
            BehaviourBaseline(
                org_id=org_id,
                entity_type=entity_type,
                entity_key=entity_key,
                metric=metric,
                sample_count=len(values),
                median=center,
                mad=spread,
                mean=mean(values),
                std_dev=std_dev(values),
                details=details,
                updated_at=utcnow(),
            )
        )
    return rows


def compute_baselines(db: Session, org_id: int) -> BaselineResult:
    """Rebuild the baselines of one organisation from its events and flows."""
    events = db.scalars(select(SecurityEvent).where(SecurityEvent.org_id == org_id)).all()
    flows = db.scalars(select(NetworkFlow).where(NetworkFlow.org_id == org_id)).all()

    accumulators: dict[tuple[str, str, str], MetricAccumulator] = {}

    # User login hours.
    user_hour_counts: dict[tuple[str, datetime], int] = defaultdict(int)
    for event in events:
        if event.username:
            user_hour_counts[(event.username, hour_bucket(event.timestamp))] += 1
        if event.username and event.event_type in LOGIN_EVENT_TYPES:
            _build(accumulators, metric="login_hour", entity_type="user",
                   entity_key=event.username, value=float(utc_hour(event.timestamp)))

    # User event volume per active hour (only hours with activity).
    for (username, _bucket), count in user_hour_counts.items():
        _build(accumulators, metric="events_per_hour", entity_type="user",
               entity_key=username, value=float(count))

    # Process starts per active hour.
    process_hour_counts: dict[tuple[str, datetime], int] = defaultdict(int)
    for event in events:
        if event.event_type in PROCESS_EVENT_TYPES and event.process_name:
            process_hour_counts[(event.process_name, hour_bucket(event.timestamp))] += 1
    for (process_name, _bucket), count in process_hour_counts.items():
        _build(accumulators, metric="runs_per_hour", entity_type="process",
               entity_key=process_name, value=float(count))

    # Network flow bytes per src->dst pair.
    for flow in flows:
        _build(accumulators, metric="flow_bytes", entity_type="network_flow",
               entity_key=f"{flow.src_ip}->{flow.dst_ip}", value=float(flow.total_bytes))

    rows = _finalize(accumulators, org_id)
    db.execute(delete(BehaviourBaseline).where(BehaviourBaseline.org_id == org_id))
    db.add_all(rows)
    db.flush()
    return BaselineResult(rows=rows, by_key={(r.entity_type, r.entity_key, r.metric): r for r in rows})
