"""ORM models for TRACEGUARD.

Account layer (Milestone 6):
  organisations     - one customer workspace
  users             - sign-in accounts (email, password hash, role)
  sessions          - revocable sign-in sessions (token kept as a hash)
  user_invites      - one-time set-password links created by an admin
  ingest_api_keys   - API keys that let an agent post events for one org
  login_attempts    - sign-in audit used for the lockout rule

Security data (every table carries org_id, so each org sees only its data):
  assets              - hosts / endpoints seen in the environment
  activity_users      - people or accounts seen in the event log
  network_flows       - one row per observed network transfer
  security_events     - normalized event log (the source of truth)
  behaviour_baselines - learned normal activity per entity and metric
  footprint_edges     - learned relationships per entity (Footprint Intelligence)
  anomalies           - scored deviations with reason and evidence
  attack_paths        - linked chains of findings, rebuilt on each engine run
  attack_path_steps   - one ordered finding inside one attack path
  proposed_actions    - containment actions waiting for an analyst decision
  proposal_audit      - immutable log of every proposal state change
  action_executions   - one simulated run of one approved action
  execution_audit     - immutable log of every execution attempt
"""

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Account layer
# ---------------------------------------------------------------------------
class Organisation(Base):
    """One customer workspace. Every data row belongs to exactly one org."""

    __tablename__ = "organisations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    plan: Mapped[str] = mapped_column(String(32), default="free")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    """A sign-in account. Email is unique inside one organisation."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    email: Mapped[str] = mapped_column(String(256), index=True)
    # Null while an invited user has not set a password yet.
    password_hash: Mapped[str | None] = mapped_column(String(128))
    full_name: Mapped[str] = mapped_column(String(200), default="")
    # owner / admin / analyst / viewer
    role: Mapped[str] = mapped_column(String(16), default="viewer", index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("org_id", "email", name="uq_users_org_email"),
    )


class Session(Base):
    """One sign-in session. Only the SHA-256 hash of the token is stored."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str | None] = mapped_column(String(64))


class UserInvite(Base):
    """One-time set-password link for a user created by an admin.

    The link carries a random token; only its hash is stored.
    """

    __tablename__ = "user_invites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IngestApiKey(Base):
    """An API key that lets a collector post events for one organisation."""

    __tablename__ = "ingest_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Last request of any kind that used this key (ingest, heartbeat or key list).
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Agent heartbeat and usage counters (Milestone 7).
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_hostname: Mapped[str | None] = mapped_column(String(128))
    agent_version: Mapped[str | None] = mapped_column(String(32))
    events_received: Mapped[int] = mapped_column(Integer, default=0)


class LoginAttempt(Base):
    """One sign-in attempt, used for the per-email and per-IP lockout."""

    __tablename__ = "login_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(256), index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------
# Security data (one org per row)
# ---------------------------------------------------------------------------
class Asset(Base):
    """A host or endpoint (workstation, server, laptop)."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    hostname: Mapped[str] = mapped_column(String(128), index=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), index=True)
    os: Mapped[str | None] = mapped_column(String(64))
    department: Mapped[str | None] = mapped_column(String(64))
    criticality: Mapped[int] = mapped_column(Integer, default=3)  # 1 low .. 5 high
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    flows: Mapped[list["NetworkFlow"]] = relationship(back_populates="asset")

    __table_args__ = (
        UniqueConstraint("org_id", "hostname", name="uq_assets_org_hostname"),
    )


class ActivityUser(Base):
    """A person or account seen in the event log (not a sign-in account)."""

    __tablename__ = "activity_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    username: Mapped[str] = mapped_column(String(128), index=True)
    display_name: Mapped[str | None] = mapped_column(String(128))
    department: Mapped[str | None] = mapped_column(String(64))
    role: Mapped[str | None] = mapped_column(String(64))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    flows: Mapped[list["NetworkFlow"]] = relationship(back_populates="user")

    __table_args__ = (
        UniqueConstraint("org_id", "username", name="uq_activity_users_org_username"),
    )


class SecurityEvent(Base):
    """A normalized security event received through the ingest endpoint.

    Every raw payload is kept in ``raw`` so an analyst can audit what the
    engine scored.
    """

    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source: Mapped[str] = mapped_column(String(64), default="unknown")
    username: Mapped[str | None] = mapped_column(String(128), index=True)
    hostname: Mapped[str | None] = mapped_column(String(128), index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64))
    dst_ip: Mapped[str | None] = mapped_column(String(64))
    process_name: Mapped[str | None] = mapped_column(String(128), index=True)
    command_line: Mapped[str | None] = mapped_column(Text)
    bytes_out: Mapped[int] = mapped_column(Integer, default=0)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0)
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        Index("ix_security_events_org_type_time", "org_id", "event_type", "timestamp"),
    )


class NetworkFlow(Base):
    """A network transfer extracted from an event.

    The Behaviour Intelligence engine computes a bytes baseline per
    source/destination pair from this table.
    """

    __tablename__ = "network_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("security_events.id"))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16), default="TCP")
    bytes_out: Mapped[int] = mapped_column(Integer, default=0)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("activity_users.id"))

    asset: Mapped[Asset | None] = relationship(back_populates="flows")
    user: Mapped[ActivityUser | None] = relationship(back_populates="flows")


class BehaviourBaseline(Base):
    """Learned normal value for one metric of one entity.

    ``median`` and ``mad`` (median absolute deviation) are used for robust
    scoring. ``mean`` and ``std_dev`` are stored for the student report.
    """

    __tablename__ = "behaviour_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)  # user / process / network_flow
    entity_key: Mapped[str] = mapped_column(String(256), index=True)
    metric: Mapped[str] = mapped_column(String(64))  # login_hour, events_per_hour, ...
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    median: Mapped[float] = mapped_column(Float, default=0)
    mad: Mapped[float] = mapped_column(Float, default=0)
    mean: Mapped[float] = mapped_column(Float, default=0)
    std_dev: Mapped[float] = mapped_column(Float, default=0)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint(
            "org_id", "entity_type", "entity_key", "metric", name="uq_baseline_org_entity_metric"
        ),
    )


class FootprintEdge(Base):
    """One learned relationship edge of one entity.

    A footprint is the set of normal relationships for one entity. There are
    three edge kinds, taken from stored events and network flows:

      login_to_host      user  -> hostname
      host_to_destination host -> "ip:port" (bytes and port are kept)
      host_to_process    host  -> process name

    ``learned_count`` is how many times the edge appeared in the learning
    window. ``detection_count`` is how many times it appeared afterwards. An
    edge is known when ``learned_count`` reaches the threshold in
    ``engine/footprint.py``; otherwise, if it appears in the detection window,
    it is new.

    Rows are rebuilt from all stored events on each engine run, exactly like
    baselines. The unique constraint makes the edge identity explicit.
    """

    __tablename__ = "footprint_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_key: Mapped[str] = mapped_column(String(256), index=True)
    edge_kind: Mapped[str] = mapped_column(String(32), index=True)
    target: Mapped[str] = mapped_column(String(256), index=True)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    learned_count: Mapped[int] = mapped_column(Integer, default=0)
    detection_count: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint(
            "org_id", "entity_key", "edge_kind", "target", name="uq_footprint_org_edge"
        ),
    )


class Anomaly(Base):
    """A scored deviation that an analyst can review.

    ``evidence`` holds the numbers behind the score (observed value, baseline,
    z-score, sample size, related event IDs). Nothing in this table triggers an
    automatic action.
    """

    __tablename__ = "anomalies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    dedupe_key: Mapped[str] = mapped_column(String(256), index=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_key: Mapped[str] = mapped_column(String(256), index=True)
    anomaly_type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)  # low/medium/high/critical
    score: Mapped[float] = mapped_column(Float, default=0)  # 0..100
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("security_events.id"))
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    status: Mapped[str] = mapped_column(String(16), default="open")
    engine_run_id: Mapped[str | None] = mapped_column(String(64), index=True)

    __table_args__ = (
        UniqueConstraint("org_id", "dedupe_key", name="uq_anomalies_org_dedupe_key"),
    )


class AttackPath(Base):
    """One chain of linked findings, rebuilt from the anomalies of a run.

    ``path_key`` is the identity used for matching: the host the chain runs
    on, or the user. ``signature`` keeps the dedupe keys of the findings, so a
    changed grouping can reuse the stored row (and its status) instead of
    making a second path. ``status`` is kept across rebuilds.
    """

    __tablename__ = "attack_paths"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    path_key: Mapped[str] = mapped_column(String(256), index=True)
    title: Mapped[str] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0)
    hostname: Mapped[str | None] = mapped_column(String(128), index=True)
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    step_count: Mapped[int] = mapped_column(Integer, default=0)
    signature: Mapped[list] = mapped_column(JSON, default=list)
    engine_run_id: Mapped[str | None] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    steps: Mapped[list["AttackPathStep"]] = relationship(
        back_populates="path", order_by="AttackPathStep.step_order"
    )

    __table_args__ = (
        UniqueConstraint("org_id", "path_key", name="uq_attack_paths_org_path_key"),
    )


class AttackPathStep(Base):
    """One finding inside a path, with its position and MITRE technique."""

    __tablename__ = "attack_path_steps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    path_id: Mapped[int] = mapped_column(ForeignKey("attack_paths.id"), index=True)
    step_order: Mapped[int] = mapped_column(Integer, default=1)
    anomaly_id: Mapped[int] = mapped_column(ForeignKey("anomalies.id"), index=True)
    anomaly_type: Mapped[str] = mapped_column(String(64))
    technique_id: Mapped[str] = mapped_column(String(16))
    technique_name: Mapped[str] = mapped_column(String(128))
    entity_type: Mapped[str] = mapped_column(String(32))
    entity_key: Mapped[str] = mapped_column(String(256))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    path: Mapped[AttackPath] = relationship(back_populates="steps")

    __table_args__ = (
        UniqueConstraint("path_id", "step_order", name="uq_attack_path_step_order"),
    )


class ProposedAction(Base):
    """One containment action suggested for an anomaly.

    Proposals are created by the engine and stay ``pending`` until an analyst
    approves or rejects them. One anomaly can have more than one proposal.
    Attack Path Intelligence also writes one path-level proposal here, so the
    approval queue needs no change. ``dedupe_key`` makes proposal generation
    repeatable: a second engine run finds the existing row instead of making a
    duplicate.
    """

    __tablename__ = "proposed_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    dedupe_key: Mapped[str] = mapped_column(String(512), index=True)
    anomaly_id: Mapped[int] = mapped_column(ForeignKey("anomalies.id"), index=True)
    action_type: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(256), index=True)
    description: Mapped[str] = mapped_column(Text)
    risk_level: Mapped[str] = mapped_column(String(16), index=True)  # low/medium/high/critical
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    # Cached copy of the execution state, so the approval queue can show it
    # without a join. The immutable record stays in action_executions.
    execution_status: Mapped[str | None] = mapped_column(String(16), index=True)
    execution_message: Mapped[str | None] = mapped_column(Text)
    execution_dry_run: Mapped[bool | None] = mapped_column(Boolean)
    execution_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("org_id", "dedupe_key", name="uq_proposed_actions_org_dedupe_key"),
        Index("ix_proposed_actions_org_status_created", "org_id", "status", "created_at"),
    )


class ProposalAudit(Base):
    """Immutable audit row for one proposal state change.

    Rows are only inserted. No API path updates or deletes them. The one
    exception is cleanup of proposals whose anomaly no longer exists after a
    rescan; those rows belong to a deleted proposal.
    """

    __tablename__ = "proposal_audit"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    proposal_id: Mapped[int] = mapped_column(ForeignKey("proposed_actions.id"), index=True)
    from_status: Mapped[str | None] = mapped_column(String(16))
    to_status: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(128), default="analyst")
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ActionExecution(Base):
    """One execution of one approved action.

    ``proposal_id`` is unique, so an approved proposal can run exactly once.
    A second request reads this row and returns the stored result instead of
    running the action again. The executor is always simulated in this
    milestone; ``dry_run`` says whether the simulation was treated as a plan
    (nothing would change) or as the closest thing to a real run.
    """

    __tablename__ = "action_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    proposal_id: Mapped[int] = mapped_column(
        ForeignKey("proposed_actions.id"), unique=True, index=True
    )
    action_type: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(256))
    approved_by: Mapped[str | None] = mapped_column(String(128))
    executed_by: Mapped[str] = mapped_column(String(128), default="analyst")
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True)
    # running / succeeded / failed
    status: Mapped[str] = mapped_column(String(16), default="running", index=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    message: Mapped[str] = mapped_column(Text, default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ExecutionAudit(Base):
    """Immutable audit row for one execution event.

    Rows are only inserted: one when the run starts and one when it ends, with
    the result and the message. Nothing in the API updates or deletes them.
    """

    __tablename__ = "execution_audit"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    execution_id: Mapped[int] = mapped_column(ForeignKey("action_executions.id"), index=True)
    proposal_id: Mapped[int] = mapped_column(ForeignKey("proposed_actions.id"), index=True)
    action_type: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(256))
    event: Mapped[str] = mapped_column(String(16))  # started / succeeded / failed
    actor: Mapped[str] = mapped_column(String(128), default="analyst")
    approved_by: Mapped[str | None] = mapped_column(String(128))
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True)
    success: Mapped[bool | None] = mapped_column(Boolean)
    message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
