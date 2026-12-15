"""Pydantic schemas: API input and output shapes.

The ingest schema is the "normalized security event" contract described in the
README. One event can carry user, asset, process and network fields; the
receiver stores what is present.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NetworkInfo(BaseModel):
    """Network transfer details."""

    src_ip: str
    dst_ip: str
    dst_port: int | None = None
    protocol: str = "TCP"
    bytes_out: int = Field(default=0, ge=0)
    bytes_in: int = Field(default=0, ge=0)


class ProcessInfo(BaseModel):
    """Process execution details."""

    name: str
    command_line: str | None = None
    parent: str | None = None


class AssetRef(BaseModel):
    """Asset reference inside an event."""

    hostname: str | None = None
    ip: str | None = None
    os: str | None = None


class EventIn(BaseModel):
    """One normalized security event.

    Example::

        {
          "event_type": "login",
          "timestamp": "2026-12-08T03:12:00Z",
          "user": "alice",
          "asset": {"hostname": "ws-01", "ip": "10.0.0.5"},
          "source": "endpoint-agent",
          "raw": {"note": "demo"}
        }
    """

    event_type: str = Field(min_length=1, max_length=64)
    timestamp: datetime
    user: str | None = None
    # Source address of the event, for example the remote address of a login.
    # Optional. When absent, the API uses network.src_ip or asset.ip.
    src_ip: str | None = Field(default=None, max_length=64)
    asset: AssetRef | None = None
    process: ProcessInfo | None = None
    network: NetworkInfo | None = None
    source: str = "unknown"
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_type")
    @classmethod
    def normalize_event_type(cls, value: str) -> str:
        return value.strip().lower()


class IngestResult(BaseModel):
    accepted: int
    stored: int
    event_ids: list[int]


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    timestamp: datetime
    source: str
    username: str | None
    hostname: str | None
    process_name: str | None
    command_line: str | None
    src_ip: str | None
    dst_ip: str | None
    bytes_out: int
    bytes_in: int
    raw: dict[str, Any]


class AnomalyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    entity_type: str
    entity_key: str
    anomaly_type: str
    severity: str
    score: float
    reason: str
    event_id: int | None
    detected_at: datetime
    window_start: datetime | None
    window_end: datetime | None
    status: str


class AnomalyDetailOut(BaseModel):
    """Anomaly plus the evidence and the event that produced it."""

    anomaly: AnomalyOut
    evidence: dict[str, Any]
    event: EventOut | None = None
    related_events: list[EventOut] = Field(default_factory=list)


class EngineRunResult(BaseModel):
    run_id: str
    anomalies_found: int
    baselines_updated: int
    events_scanned: int
    proposals_created: int = 0
    # Footprint Intelligence counts (Milestone 3).
    footprint_edges: int = 0
    footprint_new_edges: int = 0
    footprint_findings: int = 0
    # Attack Path Intelligence count (Milestone 4).
    attack_paths: int = 0


class ProposalOut(BaseModel):
    """One proposed containment action and its current decision state."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    anomaly_id: int
    action_type: str
    target: str
    description: str
    risk_level: str
    status: str
    decided_by: str | None
    decided_at: datetime | None
    note: str | None
    created_at: datetime
    # Cached execution state (Milestone 5). Null means "not run".
    execution_status: str | None = None
    execution_message: str | None = None
    execution_dry_run: bool | None = None
    execution_at: datetime | None = None


class ProposalAuditOut(BaseModel):
    """One immutable row from the proposal audit trail."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    proposal_id: int
    from_status: str | None
    to_status: str
    actor: str
    note: str | None
    created_at: datetime


class ProposalDetailOut(BaseModel):
    """A proposal plus its full audit trail, oldest first."""

    proposal: ProposalOut
    audit: list[ProposalAuditOut] = Field(default_factory=list)


class FootprintEdgeOut(BaseModel):
    """One learned relationship edge, with its known/new status."""

    entity_type: str
    entity_key: str
    edge_kind: str
    target: str
    dst_port: int | None
    status: str  # known or new
    count: int
    learned_count: int
    detection_count: int
    total_bytes: int
    first_seen: datetime
    last_seen: datetime


class FootprintSummaryOut(BaseModel):
    """One entity and the size of its footprint."""

    entity_type: str
    entity_key: str
    known_edges: int
    new_edges: int
    total_edges: int
    last_seen: datetime


class FootprintDetailOut(BaseModel):
    """One entity with its known edges against its new edges."""

    entity_type: str
    entity_key: str
    known_count: int
    new_count: int
    known_edges: list[FootprintEdgeOut] = Field(default_factory=list)
    new_edges: list[FootprintEdgeOut] = Field(default_factory=list)


class AttackPathStepOut(BaseModel):
    """One finding inside an attack path, with its technique and time."""

    step_order: int
    anomaly_id: int
    anomaly_type: str
    technique_id: str
    technique_name: str
    entity_type: str
    entity_key: str
    occurred_at: datetime


class AttackPathSummaryOut(BaseModel):
    """One attack path as it appears in the list."""

    id: int
    path_key: str
    title: str
    status: str
    severity: str
    risk_score: float
    hostname: str | None
    start_time: datetime
    end_time: datetime
    step_count: int
    techniques: list[str] = Field(default_factory=list)
    entities: list[str] = Field(default_factory=list)


class AttackPathDetailOut(AttackPathSummaryOut):
    """One attack path with its steps in time order."""

    steps: list[AttackPathStepOut] = Field(default_factory=list)


class ApproveIn(BaseModel):
    """Optional analyst note for an approval.

    ``execute`` is off by default. When it is true, the proposal is approved
    and then run in the same request. The default keeps the two steps
    separate, so the analyst always sees the decision first.
    """

    note: str | None = Field(default=None, max_length=2000)
    execute: bool = False
    dry_run: bool | None = None


class RejectIn(BaseModel):
    """A rejection must say why."""

    note: str = Field(min_length=1, max_length=2000)

    @field_validator("note")
    @classmethod
    def note_must_not_be_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A rejection note is required.")
        return cleaned


class BulkApproveIn(BaseModel):
    """Approve several pending proposals in one atomic operation."""

    proposal_ids: list[int] = Field(min_length=1)
    note: str | None = Field(default=None, max_length=2000)


class BulkApproveOut(BaseModel):
    approved: int
    proposal_ids: list[int]


class ExecuteIn(BaseModel):
    """Optional mode for one execution request.

    ``dry_run`` follows ``EXECUTION_DRY_RUN`` when it is null.
    """

    dry_run: bool | None = None


class ExecutionOut(BaseModel):
    """One stored execution of one proposal."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    proposal_id: int
    action_type: str
    target: str
    approved_by: str | None
    executed_by: str
    dry_run: bool
    status: str  # running / succeeded / failed
    success: bool
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    error: str | None
    started_at: datetime
    finished_at: datetime | None
    created_at: datetime


class ExecutionResultOut(ExecutionOut):
    """An execution plus the flag that says the result was stored earlier."""

    already_executed: bool = False


class ExecutionAuditOut(BaseModel):
    """One immutable row from the execution audit trail."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    execution_id: int
    proposal_id: int
    action_type: str
    target: str
    event: str
    actor: str
    approved_by: str | None
    dry_run: bool
    success: bool | None
    message: str | None
    created_at: datetime


class ProposalExecutionOut(BaseModel):
    """The execution state of one proposal and its audit rows."""

    proposal_id: int
    proposal_status: str
    executed: bool
    dry_run_default: bool
    execution: ExecutionOut | None = None
    audit: list[ExecutionAuditOut] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Accounts, sessions, users and organisations (Milestone 6)
# ---------------------------------------------------------------------------
class RegisterIn(BaseModel):
    """Create a new organisation and its first owner in one step."""

    org_name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    full_name: str = Field(default="", max_length=200)

    @field_validator("org_name")
    @classmethod
    def org_name_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("An organisation name is required.")
        return cleaned


class LoginIn(BaseModel):
    """Email and password. ``org`` is only needed when one email exists in
    more than one organisation."""

    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    org: str | None = Field(default=None, max_length=120)


class OrgOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str
    plan: str
    is_active: bool
    created_at: datetime


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class AuthOut(BaseModel):
    """A new session. The token is shown once and sent as a Bearer token."""

    token: str
    token_type: str = "bearer"
    expires_at: datetime
    idle_expires_at: datetime
    user: UserOut
    organisation: OrgOut


class MeOut(BaseModel):
    user: UserOut
    organisation: OrgOut
    permissions: list[str] = Field(default_factory=list)


class RefreshOut(BaseModel):
    token: str
    token_type: str = "bearer"
    expires_at: datetime
    idle_expires_at: datetime


class InviteAcceptIn(BaseModel):
    token: str = Field(min_length=10, max_length=256)
    password: str = Field(min_length=1, max_length=256)


class UserCreateIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    full_name: str = Field(default="", max_length=200)
    role: str = Field(default="viewer", max_length=16)


class UserCreatedOut(BaseModel):
    """A new (inactive) user plus the one-time set-password link."""

    user: UserOut
    invite_token: str
    invite_path: str
    invite_expires_at: datetime


class UserUpdateIn(BaseModel):
    role: str | None = Field(default=None, max_length=16)
    is_active: bool | None = None
    full_name: str | None = Field(default=None, max_length=200)


class OrgUpdateIn(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    plan: str | None = Field(default=None, max_length=32)


class IngestKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A key name is required.")
        return cleaned


class IngestKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    # Agent heartbeat and usage counters (Milestone 7).
    last_seen_at: datetime | None = None
    agent_hostname: str | None = None
    agent_version: str | None = None
    events_received: int = 0


class IngestKeyCreatedOut(IngestKeyOut):
    """A new ingest key. ``api_key`` is shown only in this response."""

    api_key: str


class HeartbeatIn(BaseModel):
    """One agent heartbeat: the host it runs on and its agent version."""

    hostname: str = Field(min_length=1, max_length=128)
    agent_version: str = Field(min_length=1, max_length=32)
    pending: int = Field(default=0, ge=0)


class HeartbeatOut(BaseModel):
    """Answer to a heartbeat: the key is valid and belongs to this org."""

    status: str = "ok"
    key_name: str
    organisation: str
    hostname: str | None = None
    agent_version: str | None = None
    events_received: int = 0
    last_seen_at: datetime | None = None
