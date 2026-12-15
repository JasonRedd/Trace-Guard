"""Normalised event shared by every parser.

``NormalizedEvent`` is the agent's own event shape. ``to_payload`` turns it
into the JSON body that ``POST /api/ingest`` accepts (the ``EventIn`` schema
of the API): event_type, UTC timestamp, user, asset, process, network,
source, raw.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_utc(value: Any) -> datetime | None:
    """Parse an ISO-8601 time or a Unix epoch number into an aware UTC time.

    Naive times are treated as UTC. Returns None when the value is not a
    valid time.
    """
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        try:
            return datetime.fromtimestamp(int(text), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def iso_utc(value: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with a trailing 'Z'."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def base_name(path: str | None) -> str | None:
    """File name part of a path ('C:\\Windows\\x.exe' or '/usr/bin/x')."""
    if not path:
        return None
    cleaned = path.strip().strip('"')
    if not cleaned:
        return None
    # Windows paths can arrive on a non-Windows machine (pure string work).
    parts = cleaned.replace("\\", "/").split("/")
    name = parts[-1] or cleaned
    return name[:128]


@dataclass
class NormalizedEvent:
    """One record in the shape that the API and the engine use.

    ``src_ip`` is a top-level field of the ingest event, so the API stores it
    in ``security_events.src_ip``. ``network`` is only set when both the
    source and the destination are known (that pair also becomes a flow).
    ``outcome`` is kept inside ``raw`` because the API has no outcome column.
    """

    event_type: str
    timestamp: datetime
    source: str
    user: str | None = None
    hostname: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str = "TCP"
    bytes_in: int = 0
    bytes_out: int = 0
    process_name: str | None = None
    command_line: str | None = None
    parent_process: str | None = None
    outcome: str | None = None
    os_name: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.event_type = self.event_type.strip().lower()[:64] or "generic_event"
        self.source = (self.source or "agent")[:64]
        if self.timestamp.tzinfo is None:
            self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)
        else:
            self.timestamp = self.timestamp.astimezone(timezone.utc)
        if self.raw is None:
            self.raw = {}

    def to_payload(self) -> dict[str, Any]:
        """Return the JSON object to send to ``POST /api/ingest``."""
        raw = dict(self.raw)
        if self.outcome is not None:
            raw["outcome"] = self.outcome
        payload: dict[str, Any] = {
            "event_type": self.event_type,
            "timestamp": iso_utc(self.timestamp),
            "source": self.source,
            "raw": raw,
        }
        if self.user:
            payload["user"] = self.user[:128]
        asset: dict[str, Any] = {}
        if self.hostname:
            asset["hostname"] = self.hostname[:128]
        if self.os_name:
            asset["os"] = self.os_name[:64]
        if asset:
            payload["asset"] = asset
        if self.src_ip:
            payload["src_ip"] = self.src_ip[:64]
        if self.process_name or self.command_line:
            process: dict[str, Any] = {}
            if self.process_name:
                process["name"] = self.process_name[:128]
            if self.command_line:
                process["command_line"] = self.command_line[:4000]
            if self.parent_process:
                process["parent"] = self.parent_process[:128]
            payload["process"] = process
        if self.src_ip and self.dst_ip:
            payload["network"] = {
                "src_ip": self.src_ip[:64],
                "dst_ip": self.dst_ip[:64],
                "dst_port": self.dst_port,
                "protocol": self.protocol or "TCP",
                "bytes_in": max(0, int(self.bytes_in or 0)),
                "bytes_out": max(0, int(self.bytes_out or 0)),
            }
        return payload
