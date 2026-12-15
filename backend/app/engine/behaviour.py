"""Behaviour Intelligence engine.

The engine works in two steps:

1. Rebuild baselines (see ``baseline.py``) from all stored events.
2. Score the activity against those baselines and save anomalies.

Three kinds of anomaly are produced in Milestone 1:

  off_hours_login          - a login outside the user's normal hours
  unusual_process_execution- a rare process or a burst of process starts
  abnormal_data_transfer   - a flow much larger than the learned normal

Each anomaly stores the reason and the evidence (observed value, baseline,
score, sample count, event ids) so an analyst can check the result by hand.
No response action is taken.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Anomaly, NetworkFlow, SecurityEvent, utcnow
from .attack_paths import run_attack_paths
from .baseline import LOGIN_EVENT_TYPES, PROCESS_EVENT_TYPES, BaselineResult, compute_baselines
from .candidates import Candidate
from .footprint import run_footprint
from .proposals import sync_proposals
from .scoring import (
    circular_hour_distance,
    clamp,
    format_bytes,
    hour_bucket,
    robust_z,
    severity_for_score,
    utc_hour,
)

# Tunable thresholds. They are constants so the report can quote exact values.
RARE_PROCESS_SHARE = 0.02        # below 2% of all process starts = rare
MIN_PROCESS_SAMPLES = 20         # need enough process history to judge rarity
MIN_BASELINE_SAMPLES = 10        # minimum observations before scoring an entity
MIN_LOGIN_SAMPLES = 5            # logins are sparse; 5 is enough for a login hour
LOGIN_HOUR_FLOOR = 0.5           # floor for a very small MAD (hours)
FLOW_BYTE_FLOOR = 1_000_000      # ignore flows below 1 MB even if unusual
FLOW_RATIO_MIN = 4.0             # at least 4x the median flow size
VOLUME_EXTRA_EVENTS = 4          # spike must add at least 4 events over baseline
VOLUME_MIN_EVENTS = 8            # ... and reach at least 8 events in one hour


def _score(z: float, base: float = 25.0, factor: float = 12.0) -> float:
    """Turn a z-score into a 0..100 score."""
    return round(clamp(base + abs(z) * factor, 0, 100), 1)


# ---------------------------------------------------------------------------
# 1. Off-hours login
# ---------------------------------------------------------------------------
def detect_off_hours_logins(events: list[SecurityEvent], baselines: BaselineResult) -> list[Candidate]:
    found: list[Candidate] = []
    for event in events:
        if event.event_type not in LOGIN_EVENT_TYPES or not event.username:
            continue
        baseline = baselines.get("user", event.username, "login_hour")
        if baseline is None or baseline.sample_count < MIN_LOGIN_SAMPLES:
            continue

        hour = utc_hour(event.timestamp)
        distance = circular_hour_distance(hour, baseline.median)
        z = robust_z(distance, 0.0, baseline.mad, floor=LOGIN_HOUR_FLOOR)
        if distance < 2 or z < 3:
            continue

        score = _score(z, base=30.0, factor=10.0)
        found.append(
            Candidate(
                entity_type="user",
                entity_key=event.username,
                anomaly_type="off_hours_login",
                score=score,
                reason=(
                    f"User '{event.username}' logged in at {hour:02d}:"
                    f"{event.timestamp.minute:02d} UTC, {distance:.1f} hours away from "
                    f"the usual {int(round(baseline.median)):02d}:00 "
                    f"(robust z={z:.1f}, "
                    f"{baseline.sample_count} logins in baseline)."
                ),
                evidence={
                    "bucket": hour_bucket(event.timestamp).isoformat(),
                    "event_id": event.id,
                    "event_type": event.event_type,
                    "timestamp": event.timestamp.isoformat(),
                    "hostname": event.hostname,
                    "source": event.source,
                    "observed_hour": hour,
                    "baseline_median_hour": round(baseline.median, 2),
                    "baseline_mad_hours": round(baseline.mad, 2),
                    "distance_hours": round(distance, 2),
                    "z_score": round(z, 2),
                    "sample_count": baseline.sample_count,
                    "baseline_histogram": baseline.details.get("histogram", {}),
                    "threshold": "distance >= 2 hours and z >= 3",
                },
                event_id=event.id,
                window_start=hour_bucket(event.timestamp),
                window_end=hour_bucket(event.timestamp),
            )
        )
    return found


# ---------------------------------------------------------------------------
# 2. Unusual process execution
# ---------------------------------------------------------------------------
def detect_unusual_processes(events: list[SecurityEvent], baselines: BaselineResult) -> list[Candidate]:
    """Flag rare processes and bursts of process starts.

    Rarity uses the global share of each process name. A burst uses the
    learned process baseline (starts per active hour).
    """
    found: list[Candidate] = []
    process_events = [e for e in events if e.event_type in PROCESS_EVENT_TYPES and e.process_name]
    if not process_events:
        return found

    counts: dict[str, int] = defaultdict(int)
    for event in process_events:
        counts[event.process_name] += 1
    total = len(process_events)

    # 2a. Rare process names (for example an attack tool that appears once).
    for name, count in sorted(counts.items(), key=lambda item: item[1]):
        share = count / total
        if total < MIN_PROCESS_SAMPLES or share > RARE_PROCESS_SHARE:
            continue
        first_event = next(e for e in process_events if e.process_name == name)
        baseline = baselines.get("process", name, "runs_per_hour")
        rarity = 1.0 - (share / RARE_PROCESS_SHARE)
        score = round(clamp(40 + rarity * 55, 0, 100), 1)
        found.append(
            Candidate(
                entity_type="process",
                entity_key=name,
                anomaly_type="unusual_process_execution",
                score=score,
                reason=(
                    f"Process '{name}' is rare: {count} of {total} process starts "
                    f"({share * 100:.2f}%), below the "
                    f"{RARE_PROCESS_SHARE * 100:.0f}% rare-process threshold. "
                    "First seen in this data set at the time shown."
                ),
                evidence={
                    "event_id": first_event.id,
                    "timestamp": first_event.timestamp.isoformat(),
                    "process": name,
                    "command_line": first_event.command_line,
                    "hostname": first_event.hostname,
                    "user": first_event.username,
                    "trigger": "rare_process",
                    "process_count": count,
                    "total_process_starts": total,
                    "process_share": round(share, 4),
                    "rare_threshold_share": RARE_PROCESS_SHARE,
                    "baseline_runs_per_hour_median": (
                        round(baseline.median, 2) if baseline else None
                    ),
                },
                event_id=first_event.id,
                window_start=hour_bucket(first_event.timestamp),
                window_end=hour_bucket(first_event.timestamp),
            )
        )

    # 2b. Process bursts: many starts of one process in a single hour.
    buckets: dict[tuple[str, datetime], list[SecurityEvent]] = defaultdict(list)
    for event in process_events:
        buckets[(event.process_name, hour_bucket(event.timestamp))].append(event)

    for (name, bucket), bucket_events in sorted(buckets.items(), key=lambda i: i[0][1]):
        baseline = baselines.get("process", name, "runs_per_hour")
        if baseline is None or baseline.sample_count < MIN_BASELINE_SAMPLES:
            continue
        observed = len(bucket_events)
        floor = max(0.5, baseline.median * 0.25)
        z = robust_z(observed, baseline.median, baseline.mad, floor=floor)
        if z < 4 or observed < baseline.median + 3 or observed < 5:
            continue
        found.append(
            Candidate(
                entity_type="process",
                entity_key=name,
                anomaly_type="unusual_process_execution",
                score=_score(z, base=20.0, factor=10.0),
                reason=(
                    f"Process '{name}' started {observed} times in the hour starting "
                    f"{bucket.isoformat()}; the baseline median is "
                    f"{baseline.median:.1f} starts per active hour (robust z={z:.1f})."
                ),
                evidence={
                    "bucket": bucket.isoformat(),
                    "event_ids": [e.id for e in bucket_events],
                    "process": name,
                    "trigger": "process_burst",
                    "observed_runs_per_hour": observed,
                    "baseline_median_runs_per_hour": round(baseline.median, 2),
                    "baseline_mad": round(baseline.mad, 2),
                    "z_score": round(z, 2),
                    "sample_count": baseline.sample_count,
                    "hostname": bucket_events[0].hostname,
                    "user": bucket_events[0].username,
                    "threshold": "z >= 4 and at least 3 starts over the median",
                },
                event_id=bucket_events[-1].id,
                window_start=bucket,
                window_end=bucket,
            )
        )
    return found


# ---------------------------------------------------------------------------
# 3. Abnormal data transfer volume
# ---------------------------------------------------------------------------
def detect_abnormal_transfers(flows: list[NetworkFlow], baselines: BaselineResult) -> list[Candidate]:
    found: list[Candidate] = []
    for flow in flows:
        key = f"{flow.src_ip}->{flow.dst_ip}"
        baseline = baselines.get("network_flow", key, "flow_bytes")
        if baseline is None or baseline.sample_count < MIN_BASELINE_SAMPLES:
            continue
        if flow.total_bytes < FLOW_BYTE_FLOOR:
            continue
        floor = max(baseline.median * 0.05, 1024.0)
        z = robust_z(float(flow.total_bytes), baseline.median, baseline.mad, floor=floor)
        ratio = flow.total_bytes / baseline.median if baseline.median > 0 else 0.0
        if z < 3 or ratio < FLOW_RATIO_MIN:
            continue

        port = f":{flow.dst_port}" if flow.dst_port else ""
        found.append(
            Candidate(
                entity_type="network_flow",
                entity_key=key,
                anomaly_type="abnormal_data_transfer",
                score=round(clamp(35 + min(z, 6) * 10, 0, 100), 1),
                reason=(
                    f"Flow {flow.src_ip} -> {flow.dst_ip}{port} transferred "
                    f"{format_bytes(flow.total_bytes)}, about {ratio:.0f}x the baseline "
                    f"median of {format_bytes(baseline.median)} for this pair "
                    f"(robust z={z:.1f}, {baseline.sample_count} flows in baseline)."
                ),
                evidence={
                    "bucket": hour_bucket(flow.timestamp).isoformat(),
                    "flow_id": flow.id,
                    "event_id": flow.event_id,
                    "timestamp": flow.timestamp.isoformat(),
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "dst_port": flow.dst_port,
                    "protocol": flow.protocol,
                    "observed_bytes": flow.total_bytes,
                    "observed_bytes_human": format_bytes(flow.total_bytes),
                    "baseline_median_bytes": round(baseline.median, 1),
                    "baseline_mad_bytes": round(baseline.mad, 1),
                    "ratio_to_median": round(ratio, 1),
                    "z_score": round(z, 2),
                    "sample_count": baseline.sample_count,
                    "user": flow.user.username if flow.user else None,
                    "hostname": flow.asset.hostname if flow.asset else None,
                    "threshold": f"z >= 3, at least {FLOW_RATIO_MIN:.0f}x median, "
                                 f"at least {format_bytes(FLOW_BYTE_FLOOR)}",
                },
                event_id=flow.event_id,
                window_start=hour_bucket(flow.timestamp),
                window_end=hour_bucket(flow.timestamp),
            )
        )
    return found


# ---------------------------------------------------------------------------
# 4. Optional extra: unusual event volume for a user
# ---------------------------------------------------------------------------
def detect_event_volume_spikes(events: list[SecurityEvent], baselines: BaselineResult) -> list[Candidate]:
    """Flag a user-hour with far more events than the learned normal."""
    found: list[Candidate] = []
    buckets: dict[tuple[str, datetime], list[SecurityEvent]] = defaultdict(list)
    for event in events:
        if event.username:
            buckets[(event.username, hour_bucket(event.timestamp))].append(event)

    for (username, bucket), bucket_events in sorted(buckets.items(), key=lambda i: i[0][1]):
        baseline = baselines.get("user", username, "events_per_hour")
        if baseline is None or baseline.sample_count < MIN_BASELINE_SAMPLES:
            continue
        observed = len(bucket_events)
        z = robust_z(float(observed), baseline.median, baseline.mad, floor=1.0)
        if (
            z < 4
            or observed < VOLUME_MIN_EVENTS
            or observed < baseline.median + VOLUME_EXTRA_EVENTS
        ):
            continue
        found.append(
            Candidate(
                entity_type="user",
                entity_key=username,
                anomaly_type="unusual_activity_volume",
                score=_score(z, base=20.0, factor=10.0),
                reason=(
                    f"User '{username}' produced {observed} events in the hour starting "
                    f"{bucket.isoformat()}, against a baseline median of "
                    f"{baseline.median:.1f} events per active hour (robust z={z:.1f})."
                ),
                evidence={
                    "bucket": bucket.isoformat(),
                    "event_ids": [e.id for e in bucket_events],
                    "user": username,
                    "observed_events": observed,
                    "baseline_median_events_per_hour": round(baseline.median, 2),
                    "baseline_mad": round(baseline.mad, 2),
                    "z_score": round(z, 2),
                    "sample_count": baseline.sample_count,
                    "threshold": "z >= 4 and at least 4 events over the median",
                },
                event_id=bucket_events[-1].id,
                window_start=bucket,
                window_end=bucket,
            )
        )
    return found


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def run_engine(db: Session, org_id: int) -> dict:
    """Rebuild baselines, score activity, and save anomalies for one org.

    Only the events and flows of ``org_id`` are read and written. Returns a
    summary dict for the API response.
    """
    run_id = uuid.uuid4().hex
    baseline_result = compute_baselines(db, org_id)

    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.org_id == org_id)
            .order_by(SecurityEvent.timestamp)
        )
    )
    flows = list(
        db.scalars(
            select(NetworkFlow)
            .where(NetworkFlow.org_id == org_id)
            .order_by(NetworkFlow.timestamp)
        )
    )

    # Footprint Intelligence learns the relationship edges, then adds its own
    # new-edge findings next to the Behaviour Intelligence findings.
    footprint_edges, footprint_candidates = run_footprint(db, events, flows, org_id)

    candidates: list[Candidate] = []
    candidates += detect_off_hours_logins(events, baseline_result)
    candidates += detect_unusual_processes(events, baseline_result)
    candidates += detect_abnormal_transfers(flows, baseline_result)
    candidates += detect_event_volume_spikes(events, baseline_result)
    candidates += footprint_candidates

    existing = {
        a.dedupe_key: a for a in db.scalars(select(Anomaly).where(Anomaly.org_id == org_id))
    }
    seen: set[str] = set()
    for candidate in candidates:
        key = candidate.dedupe_key
        seen.add(key)
        row = existing.get(key)
        if row is None:
            row = Anomaly(org_id=org_id, dedupe_key=key)
            db.add(row)
        row.entity_type = candidate.entity_type
        row.entity_key = candidate.entity_key
        row.anomaly_type = candidate.anomaly_type
        row.severity = candidate.severity
        row.score = candidate.score
        row.reason = candidate.reason
        row.evidence = candidate.evidence
        row.event_id = candidate.event_id
        row.window_start = candidate.window_start
        row.window_end = candidate.window_end
        row.detected_at = utcnow()
        row.status = "open"
        row.engine_run_id = run_id

    # Flush the updates first. Without it the cleanup below would remove rows
    # while their changes are still pending, and the commit would fail.
    db.flush()

    # Remove findings that no longer match the data (for example after a
    # re-seed), then create the missing pending proposals. An existing
    # proposal keeps its decision, so an approval is never lost on a rescan.
    proposals_created = sync_proposals(db, run_id, org_id)

    # Attack Path Intelligence links the saved findings into ordered chains
    # and gives each chain one containment proposal. It reads the anomalies
    # of this run only; it does not change any score.
    attack_paths, path_proposals = run_attack_paths(db, run_id, org_id)
    proposals_created += path_proposals
    db.commit()

    return {
        "run_id": run_id,
        "anomalies_found": len(candidates),
        "baselines_updated": len(baseline_result.rows),
        "events_scanned": len(events),
        "proposals_created": proposals_created,
        "footprint_edges": len(footprint_edges),
        "footprint_new_edges": sum(1 for edge in footprint_edges.values() if edge.is_new),
        "footprint_findings": len(footprint_candidates),
        "attack_paths": attack_paths,
    }
