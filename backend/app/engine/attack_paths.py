"""Attack Path Intelligence: link findings into an ordered attack path.

Input: the rows already in the ``anomalies`` table for the current engine run.
Nothing new is detected here. The findings stay exactly as Behaviour
Intelligence and Footprint Intelligence saved them.

Linking rule
------------
Each finding is placed on the entities it concerns:

* the host from its evidence (``hostname``), or its own key when the finding
  is about a host;
* the user from its evidence or its key.

Two findings join the same path when they share a host. This is the rule the
README explains: a login finding on a host, then a process finding on that
same host, then a network flow from that host form one chain. When a finding
has no host, it joins findings of the same user instead.

Steps are ordered by time, earliest first. One path exists per linked group.
A path that contains a single finding is still a path, so nothing is lost.

Rebuild and identity
--------------------
Paths are rebuilt on each engine run into two tables, ``attack_paths`` and
``attack_path_steps``. A path keeps its database id when its host is the same,
or when it still shares at least one finding with the stored path. A status
that an analyst set is kept. A group that no longer exists is deleted with its
steps.

One containment proposal
------------------------
Each path gets one proposal for the single most useful containment action:
isolate the host when the path has a host, otherwise disable the user. The
proposal uses the existing ``proposed_actions`` table and the existing audit
trail, so the approval queue works with no changes. A path that already has a
proposal is never given a second one, whatever the decision on it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import Anomaly, AttackPath, AttackPathStep, ProposedAction, ProposalAudit, utcnow
from .proposals import PENDING, ProposalSpec, _risk  # noqa: PLC2701 - shared rule helper
from .scoring import clamp, severity_for_score
from .techniques import (
    CREDENTIAL_DUMPING,
    EXFILTRATION,
    VALID_ACCOUNTS,
    technique_for,
)

PATH_OPEN = "open"

# A longer chain is more risky than its worst single finding.
CHAIN_STEP_BONUS = 4.0


def _naive(value: datetime | None) -> datetime:
    """UTC datetime without tzinfo, so SQLite and Postgres compare the same."""
    if value is None:
        return datetime.min
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _when(anomaly: Anomaly) -> datetime:
    return anomaly.window_start or anomaly.detected_at


def _hosts(anomaly: Anomaly) -> set[str]:
    """The hosts this finding touches."""
    hosts: set[str] = set()
    evidence = anomaly.evidence or {}
    hostname = evidence.get("hostname")
    if hostname:
        hosts.add(str(hostname))
    if anomaly.entity_type == "host" and anomaly.entity_key:
        hosts.add(anomaly.entity_key)
    return hosts


def _users(anomaly: Anomaly) -> set[str]:
    """The users this finding touches."""
    users: set[str] = set()
    evidence = anomaly.evidence or {}
    if anomaly.entity_type == "user" and anomaly.entity_key:
        users.add(anomaly.entity_key)
    user = evidence.get("user")
    if user:
        users.add(str(user))
    return users


def findings_link(left: Anomaly, right: Anomaly) -> bool:
    """True when two findings belong to the same attack path.

    Shared host first. A finding with no host links on a shared user.
    """
    left_hosts, right_hosts = _hosts(left), _hosts(right)
    if left_hosts & right_hosts:
        return True
    if _users(left) & _users(right):
        return not left_hosts or not right_hosts
    return False


@dataclass
class PathGroup:
    """One linked group of findings, in time order."""

    anomalies: list[Anomaly] = field(default_factory=list)
    host: str | None = None
    users: list[str] = field(default_factory=list)

    @property
    def signature(self) -> list[str]:
        return [anomaly.dedupe_key for anomaly in self.anomalies]

    @property
    def path_key(self) -> str:
        if self.host:
            return f"host:{self.host}"
        if self.users:
            return f"user:{self.users[0]}"
        return f"finding:{self.anomalies[0].dedupe_key}"

    @property
    def start(self) -> datetime:
        return _when(self.anomalies[0])

    @property
    def end(self) -> datetime:
        return _when(self.anomalies[-1])

    @property
    def techniques(self) -> set[str]:
        return {
            technique_for(anomaly.anomaly_type, anomaly.entity_key, anomaly.evidence)[0]
            for anomaly in self.anomalies
        }

    @property
    def score(self) -> float:
        worst = max(anomaly.score for anomaly in self.anomalies)
        bonus = CHAIN_STEP_BONUS * (len(self.anomalies) - 1)
        return round(clamp(worst + bonus, 0, 100), 1)

    @property
    def severity(self) -> str:
        return severity_for_score(self.score)

    @property
    def title(self) -> str:
        name = self.host or (self.users[0] if self.users else self.anomalies[0].entity_key)
        techniques = self.techniques
        if EXFILTRATION in techniques:
            return f"Suspected data theft from {name}"
        if CREDENTIAL_DUMPING[0] in techniques:
            return f"Suspected credential dump on {name}"
        if VALID_ACCOUNTS in techniques:
            return f"Suspected credential attack on {name}"
        return f"Suspicious activity on {name}"


def group_findings(findings: list[Anomaly]) -> list[PathGroup]:
    """Split the findings into linked groups, time ordered."""
    ordered = sorted(findings, key=lambda a: (_naive(_when(a)), a.id or 0))
    parent = list(range(len(ordered)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    for left in range(len(ordered)):
        for right in range(left + 1, len(ordered)):
            if findings_link(ordered[left], ordered[right]):
                union(left, right)

    buckets: dict[int, list[Anomaly]] = {}
    for index, anomaly in enumerate(ordered):
        buckets.setdefault(find(index), []).append(anomaly)

    groups: list[PathGroup] = []
    for members in buckets.values():
        host_counts: dict[str, int] = {}
        users: set[str] = set()
        for anomaly in members:
            for host in _hosts(anomaly):
                host_counts[host] = host_counts.get(host, 0) + 1
            users.update(_users(anomaly))
        host = None
        if host_counts:
            # Most mentioned host wins; the name breaks a tie deterministically.
            host = sorted(host_counts.items(), key=lambda item: (-item[1], item[0]))[0][0]
        groups.append(
            PathGroup(
                anomalies=sorted(members, key=lambda a: (_naive(_when(a)), a.id or 0)),
                host=host,
                users=sorted(users),
            )
        )

    groups.sort(key=lambda g: (_naive(g.start), g.anomalies[0].dedupe_key))
    return groups


def sync_paths(db: Session, run_id: str, org_id: int) -> int:
    """Rebuild the stored paths of one org from the findings of this run."""
    findings = list(
        db.scalars(
            select(Anomaly).where(
                Anomaly.org_id == org_id, Anomaly.engine_run_id == run_id
            )
        )
    )
    groups = group_findings(findings)

    existing = list(db.scalars(select(AttackPath).where(AttackPath.org_id == org_id)))
    by_key = {path.path_key: path for path in existing}
    used: set[int] = set()
    now = utcnow()

    for group in groups:
        row = by_key.get(group.path_key)
        if row is not None and row.id in used:
            row = None
        if row is None:
            # The grouping around this chain changed. Reuse the stored path
            # that shares the most findings, so the id and status survive.
            best: AttackPath | None = None
            best_overlap = 0
            group_signature = set(group.signature)
            for candidate in existing:
                if candidate.id in used:
                    continue
                overlap = len(set(candidate.signature or []) & group_signature)
                if overlap > best_overlap:
                    best, best_overlap = candidate, overlap
            row = best

        if row is None:
            row = AttackPath(
                org_id=org_id, path_key=group.path_key, status=PATH_OPEN, created_at=now
            )
            db.add(row)
        else:
            db.execute(delete(AttackPathStep).where(AttackPathStep.path_id == row.id))
        used.add(row.id)

        row.path_key = group.path_key
        row.title = group.title
        row.status = row.status or PATH_OPEN
        row.severity = group.severity
        row.risk_score = group.score
        row.hostname = group.host
        row.start_time = group.start
        row.end_time = group.end
        row.step_count = len(group.anomalies)
        row.signature = group.signature
        row.engine_run_id = run_id
        row.updated_at = now
        db.flush()

        for order, anomaly in enumerate(group.anomalies, start=1):
            technique_id, technique_name = technique_for(
                anomaly.anomaly_type, anomaly.entity_key, anomaly.evidence
            )
            db.add(
                AttackPathStep(
                    org_id=org_id,
                    path_id=row.id,
                    step_order=order,
                    anomaly_id=anomaly.id,
                    anomaly_type=anomaly.anomaly_type,
                    technique_id=technique_id,
                    technique_name=technique_name,
                    entity_type=anomaly.entity_type,
                    entity_key=anomaly.entity_key,
                    occurred_at=_when(anomaly),
                )
            )

    # A path whose findings are gone is removed with its steps.
    for row in existing:
        if row.id in used:
            continue
        db.execute(delete(AttackPathStep).where(AttackPathStep.path_id == row.id))
        db.delete(row)

    db.flush()
    return len(groups)


def containment_for(path: AttackPath) -> ProposalSpec:
    """The single most useful containment action for one path."""
    severity = path.severity
    if path.hostname:
        return ProposalSpec(
            action_type="isolate_host",
            target=path.hostname,
            description=(
                f"Isolate host {path.hostname} to stop the attack path "
                f"'{path.title}' ({path.step_count} findings)."
            ),
            risk_level=_risk(severity, low="high"),
        )
    user = path.path_key.split(":", 1)[-1] if path.path_key.startswith("user:") else None
    if user:
        return ProposalSpec(
            action_type="disable_user",
            target=user,
            description=(
                f"Disable user {user} while the attack path '{path.title}' "
                "is reviewed."
            ),
            risk_level=_risk(severity, high="high"),
        )
    return ProposalSpec(
        action_type="investigate_entity",
        target=path.path_key.split(":", 1)[-1],
        description=f"Investigate the attack path '{path.title}'.",
        risk_level=_risk(severity, high="high"),
    )


def sync_path_proposals(db: Session, org_id: int) -> int:
    """Give each path exactly one containment proposal.

    A path that already has a proposal keeps it, decided or pending, so a
    decision is never lost and no duplicate is made. Returns the number of
    new proposals. The caller commits.
    """
    paths = list(
        db.scalars(select(AttackPath).where(AttackPath.org_id == org_id).order_by(AttackPath.id))
    )
    existing_keys = set(
        db.scalars(select(ProposedAction.dedupe_key).where(ProposedAction.org_id == org_id))
    )
    now = utcnow()
    created = 0

    for path in paths:
        prefix = f"attack_path:{path.id}|"
        if any(key.startswith(prefix) for key in existing_keys):
            continue
        first_step = db.scalar(
            select(AttackPathStep)
            .where(AttackPathStep.path_id == path.id)
            .order_by(AttackPathStep.step_order)
        )
        if first_step is None:
            continue

        spec = containment_for(path)
        key = f"{prefix}{spec.action_type}|{spec.target}"
        proposal = ProposedAction(
            org_id=org_id,
            dedupe_key=key,
            anomaly_id=first_step.anomaly_id,
            action_type=spec.action_type,
            target=spec.target,
            description=spec.description,
            risk_level=spec.risk_level,
            status=PENDING,
            created_at=now,
        )
        db.add(proposal)
        db.flush()
        db.add(
            ProposalAudit(
                org_id=org_id,
                proposal_id=proposal.id,
                from_status=None,
                to_status=PENDING,
                actor="engine",
                note="Generated by Attack Path Intelligence.",
                created_at=now,
            )
        )
        existing_keys.add(key)
        created += 1

    db.flush()
    return created


def run_attack_paths(db: Session, run_id: str, org_id: int) -> tuple[int, int]:
    """Rebuild the paths of one org, then add the missing path proposals.

    Returns ``(path_count, proposals_created)``. The caller commits.
    """
    path_count = sync_paths(db, run_id, org_id)
    proposals_created = sync_path_proposals(db, org_id)
    return path_count, proposals_created
