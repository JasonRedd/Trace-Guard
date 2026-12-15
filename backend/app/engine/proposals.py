"""Rule-based proposal generator for the approval queue.

The Behaviour Intelligence engine calls :func:`sync_proposals` at the end of
every run. For each anomaly that is still present, a small fixed rule set
chooses one or more containment actions from the anomaly type, the entity type
and the evidence.

The rules are deterministic. There is no model, no random choice and no
external call, so the same anomalies always produce the same proposals.

Proposal life cycle::

    pending --approve--> approved
    pending --reject---> rejected
    approved ----------> executed   (a later milestone)

Only a pending proposal can be decided. The API enforces that rule with a
conditional UPDATE.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import Anomaly, ProposalAudit, ProposedAction, utcnow

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
EXECUTED = "executed"

STATUSES = (PENDING, APPROVED, REJECTED, EXECUTED)
RISK_LEVELS = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class ProposalSpec:
    """One action the rules want to propose, before it is saved."""

    action_type: str
    target: str
    description: str
    risk_level: str


def _risk(severity: str, low: str = "medium", high: str = "critical") -> str:
    """Map an anomaly severity to a proposal risk level."""
    if severity == "critical":
        return high
    if severity == "high":
        return "high"
    if severity == "medium":
        return "medium"
    return low


def propose_for(anomaly: Anomaly) -> list[ProposalSpec]:
    """Return the containment actions for one anomaly.

    The function only reads the anomaly fields, so it is easy to unit test and
    easy to quote in the project report.
    """
    kind = anomaly.anomaly_type
    key = anomaly.entity_key
    evidence = anomaly.evidence or {}
    specs: list[ProposalSpec] = []

    if kind == "off_hours_login":
        specs.append(
            ProposalSpec(
                action_type="disable_user",
                target=key,
                description=f"Disable user {key} and revoke active sessions.",
                risk_level=_risk(anomaly.severity),
            )
        )
        if anomaly.severity == "critical":
            specs.append(
                ProposalSpec(
                    action_type="force_password_reset",
                    target=key,
                    description=f"Force a password reset for user {key}.",
                    risk_level="high",
                )
            )

    elif kind == "unusual_process_execution":
        specs.append(
            ProposalSpec(
                action_type="kill_process",
                target=key,
                description=f"Stop process {key} on the affected host.",
                risk_level=_risk(anomaly.severity),
            )
        )
        hostname = evidence.get("hostname")
        if hostname:
            specs.append(
                ProposalSpec(
                    action_type="isolate_host",
                    target=hostname,
                    description=f"Isolate host {hostname} from the network.",
                    risk_level=_risk(anomaly.severity),
                )
            )

    elif kind == "abnormal_data_transfer":
        dst_ip = evidence.get("dst_ip") or key.split("->")[-1]
        specs.append(
            ProposalSpec(
                action_type="block_destination",
                target=dst_ip,
                description=f"Block outbound traffic to {dst_ip}.",
                risk_level=_risk(anomaly.severity, low="high"),
            )
        )
        host = evidence.get("hostname") or evidence.get("src_ip")
        if host and anomaly.severity in ("high", "critical"):
            specs.append(
                ProposalSpec(
                    action_type="isolate_host",
                    target=host,
                    description=f"Isolate host {host} from the network.",
                    risk_level=_risk(anomaly.severity),
                )
            )

    elif kind == "unusual_activity_volume":
        specs.append(
            ProposalSpec(
                action_type="disable_user",
                target=key,
                description=f"Suspend user {key} while the activity is reviewed.",
                risk_level=_risk(anomaly.severity, high="high"),
            )
        )

    elif kind == "new_destination":
        # Footprint Intelligence: a host reached a destination it never used.
        dst_ip = evidence.get("dst_ip") or evidence.get("target") or key
        specs.append(
            ProposalSpec(
                action_type="block_destination",
                target=dst_ip,
                description=(
                    f"Block outbound traffic to the new destination {dst_ip}."
                ),
                risk_level=_risk(anomaly.severity, low="medium"),
            )
        )
        host = evidence.get("hostname")
        if host and anomaly.severity in ("high", "critical"):
            specs.append(
                ProposalSpec(
                    action_type="isolate_host",
                    target=host,
                    description=f"Isolate host {host} from the network.",
                    risk_level=_risk(anomaly.severity),
                )
            )

    elif kind == "new_process_on_host":
        # Footprint Intelligence: a host ran a process it never ran before.
        process = evidence.get("process") or evidence.get("target") or "unknown"
        specs.append(
            ProposalSpec(
                action_type="kill_process",
                target=process,
                description=(
                    f"Stop the new process {process} on host {key} and block it."
                ),
                risk_level=_risk(anomaly.severity),
            )
        )
        if anomaly.severity in ("high", "critical"):
            specs.append(
                ProposalSpec(
                    action_type="isolate_host",
                    target=key,
                    description=f"Isolate host {key} from the network.",
                    risk_level=_risk(anomaly.severity),
                )
            )

    elif kind == "new_login_pair":
        # Footprint Intelligence: a user logged in to a host for the first time.
        host = evidence.get("hostname") or "unknown host"
        specs.append(
            ProposalSpec(
                action_type="investigate_entity",
                target=f"{key}->{host}",
                description=(
                    f"Review the first login of user {key} to host {host}."
                ),
                risk_level=_risk(anomaly.severity),
            )
        )
        if anomaly.severity != "low":
            specs.append(
                ProposalSpec(
                    action_type="disable_user",
                    target=key,
                    description=(
                        f"Suspend user {key} while the new login pair is reviewed."
                    ),
                    risk_level=_risk(anomaly.severity, high="high"),
                )
            )

    else:
        # Safe fallback: a new anomaly type still reaches an analyst.
        specs.append(
            ProposalSpec(
                action_type="investigate_entity",
                target=key,
                description=f"Investigate {anomaly.entity_type} {key}.",
                risk_level="low",
            )
        )

    return specs


def proposal_key(anomaly: Anomaly, spec: ProposalSpec) -> str:
    """Stable identity for one proposal, used to stop duplicates on re-runs."""
    return f"{anomaly.dedupe_key}|{spec.action_type}|{spec.target}"


def sync_proposals(db: Session, run_id: str, org_id: int) -> int:
    """Apply the rule set to the anomalies of one engine run.

    * Removes anomalies from older runs, plus their proposals and audit rows.
    * Adds a pending proposal for each rule that has no row yet.
    * Leaves existing proposals untouched, so a decision survives a rescan.

    Returns the number of new proposals. The caller commits.
    """
    # 1. Anomalies that this run did not produce are stale. Remove their
    #    proposals first, then the anomalies themselves (foreign keys).
    stale_ids = list(
        db.scalars(
            select(Anomaly.id).where(
                Anomaly.org_id == org_id, Anomaly.engine_run_id != run_id
            )
        )
    )
    if stale_ids:
        stale_proposals = list(
            db.scalars(select(ProposedAction.id).where(ProposedAction.anomaly_id.in_(stale_ids)))
        )
        if stale_proposals:
            db.execute(
                delete(ProposalAudit).where(ProposalAudit.proposal_id.in_(stale_proposals))
            )
            db.execute(delete(ProposedAction).where(ProposedAction.id.in_(stale_proposals)))
        db.execute(delete(Anomaly).where(Anomaly.id.in_(stale_ids)))
        db.flush()

    # 2. Create the missing proposals for the current anomalies.
    anomalies = list(
        db.scalars(
            select(Anomaly).where(
                Anomaly.org_id == org_id, Anomaly.engine_run_id == run_id
            )
        )
    )
    existing_keys = set(
        db.scalars(select(ProposedAction.dedupe_key).where(ProposedAction.org_id == org_id))
    )

    created = 0
    now = utcnow()
    for anomaly in anomalies:
        for spec in propose_for(anomaly):
            key = proposal_key(anomaly, spec)
            if key in existing_keys:
                continue
            proposal = ProposedAction(
                org_id=org_id,
                dedupe_key=key,
                anomaly_id=anomaly.id,
                action_type=spec.action_type,
                target=spec.target,
                description=spec.description,
                risk_level=spec.risk_level,
                status=PENDING,
                created_at=now,
            )
            db.add(proposal)
            db.flush()
            # The first audit row records how the proposal came to exist.
            db.add(
                ProposalAudit(
                    org_id=org_id,
                    proposal_id=proposal.id,
                    from_status=None,
                    to_status=PENDING,
                    actor="engine",
                    note="Generated by the Behaviour Intelligence engine.",
                    created_at=now,
                )
            )
            existing_keys.add(key)
            created += 1

    db.flush()
    return created
