"""Pydantic schemas: API input and output shapes.

The ingest schema is the "normalized security event" contract described in the
README. One event can carry user, asset, process and network fields; the
receiver stores what is present.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NetworkInfo(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int | None = None
    protocol: str = "TCP"
    bytes_out: int = Field(default=0, ge=0)
    bytes_in: int = Field(default=0, ge=0)


class ProcessInfo(BaseModel):
    name: str
    command_line: str | None = None
    parent: str | None = None


class AssetRef(BaseModel):
    hostname: str | None = None
    ip: str | None = None
    os: str | None = None


class EventIn(BaseModel):
    event_type: str = Field(min_length=1, max_length=64)
    timestamp: datetime
    user: str | None = None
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
    footprint_edges: int = 0
    footprint_new_edges: int = 0
    footprint_findings: int = 0
    attack_paths: int = 0


class ProposalOut(BaseModel):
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
    execution_status: str | None = None
    execution_message: str | None = None
    execution_dry_run: bool | None = None
    execution_at: datetime | None = None


class ProposalAuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    proposal_id: int
    from_status: str | None
    to_status: str
    actor: str
    note: str | None
    created_at: datetime


class ProposalDetailOut(BaseModel):
    proposal: ProposalOut
    audit: list[ProposalAuditOut] = Field(default_factory=list)


class FootprintEdgeOut(BaseModel):
    entity_type: str
    entity_key: str
    edge_kind: str
    target: str
    dst_port: int | None
    status: str
    count: int
    learned_count: int
    detection_count: int
    total_bytes: int
    first_seen: datetime
    last_seen: datetime


class FootprintSummaryOut(BaseModel):
    entity_type: str
    entity_key: str
    known_edges: int
    new_edges: int
    total_edges: int
    last_seen: datetime


class FootprintDetailOut(BaseModel):
    entity_type: str
    entity_key: str
    known_count: int
    new_count: int
    known_edges: list[FootprintEdgeOut] = Field(default_factory=list)
    new_edges: list[FootprintEdgeOut] = Field(default_factory=list)


class AttackPathStepOut(BaseModel):
    step_order: int
    anomaly_id: int
    anomaly_type: str
    technique_id: str
    technique_name: str
    entity_type: str
    entity_key: str
    occurred_at: datetime


class AttackPathSummaryOut(BaseModel):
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
    steps: list[AttackPathStepOut] = Field(default_factory=list)


class ApproveIn(BaseModel):
    note: str | None = Field(default=None, max_length=2000)
    execute: bool = False
    dry_run: bool | None = None
    connector_id: int | None = None


class RejectIn(BaseModel):
    note: str = Field(min_length=1, max_length=2000)

    @field_validator("note")
    @classmethod
    def note_must_not_be_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A rejection note is required.")
        return cleaned


class BulkApproveIn(BaseModel):
    proposal_ids: list[int] = Field(min_length=1)
    note: str | None = Field(default=None, max_length=2000)


class BulkApproveOut(BaseModel):
    approved: int
    proposal_ids: list[int]


class ExecuteIn(BaseModel):
    dry_run: bool | None = None
    connector_id: int | None = None


class ExecutionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    proposal_id: int
    action_type: str
    target: str
    connector_id: int | None = None
    connector_name: str | None = None
    connector_type: str | None = None
    approved_by: str | None
    executed_by: str
    dry_run: bool
    status: str
    success: bool
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    error: str | None
    started_at: datetime
    finished_at: datetime | None
    created_at: datetime


class ExecutionResultOut(ExecutionOut):
    already_executed: bool = False


class ExecutionAuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    execution_id: int
    proposal_id: int
    action_type: str
    target: str
    connector_id: int | None = None
    connector_name: str | None = None
    event: str
    actor: str
    approved_by: str | None
    dry_run: bool
    success: bool | None
    message: str | None
    error: str | None = None
    created_at: datetime


class ProposalExecutionOut(BaseModel):
    proposal_id: int
    proposal_status: str
    executed: bool
    dry_run_default: bool
    execution: ExecutionOut | None = None
    audit: list[ExecutionAuditOut] = Field(default_factory=list)


class RegisterIn(BaseModel):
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
    last_seen_at: datetime | None = None
    agent_hostname: str | None = None
    agent_version: str | None = None
    events_received: int = 0


class IngestKeyCreatedOut(IngestKeyOut):
    api_key: str


class HeartbeatIn(BaseModel):
    hostname: str = Field(min_length=1, max_length=128)
    agent_version: str = Field(min_length=1, max_length=32)
    pending: int = Field(default=0, ge=0)


class HeartbeatOut(BaseModel):
    status: str = "ok"
    key_name: str
    organisation: str
    hostname: str | None = None
    agent_version: str | None = None
    events_received: int = 0
    last_seen_at: datetime | None = None


class ConnectorCreateIn(BaseModel):
    type: str = Field(min_length=1, max_length=16)
    name: str = Field(min_length=1, max_length=120)
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = False
    dry_run: bool = True
    allow_analysts: bool = False

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A connector name is required.")
        return cleaned


class ConnectorUpdateIn(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    config: dict[str, Any] | None = None
    enabled: bool | None = None
    dry_run: bool | None = None
    allow_analysts: bool | None = None

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A connector name is required.")
        return cleaned


class ConnectorOut(BaseModel):
    id: int
    name: str
    type: str
    config: dict[str, Any]
    enabled: bool
    dry_run: bool
    allow_analysts: bool
    created_by: str
    created_at: datetime
    updated_at: datetime
    last_tested_at: datetime | None = None
    last_test_success: bool | None = None
    last_test_message: str | None = None


class AvailableConnectorOut(BaseModel):
    id: int
    name: str
    type: str
    dry_run: bool
    allow_analysts: bool


class ConnectorTestIn(BaseModel):
    dry_run: bool | None = None


class ConnectorTestOut(BaseModel):
    connector_id: int
    name: str
    type: str
    dry_run: bool
    status: str
    success: bool
    message: str
    done: list[str] = Field(default_factory=list)
    request: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    error: str | None = None
    duration_ms: int = 0
    tested_at: datetime
