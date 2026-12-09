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
