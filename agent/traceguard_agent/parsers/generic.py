"""Generic mapping from a flat record (JSON object or CSV row) to an event.

Used by ``generic_json`` and ``generic_csv``. Field names may be the API
names or common aliases:

  event_type  type, event, event_type
  timestamp   ts, time, timestamp, @timestamp
  user        user, username, account
  hostname    host, hostname, computer
  src_ip      src_ip, source_ip, src, ip
  dst_ip      dst_ip, destination_ip, dest, destination
  dst_port    dst_port, port
  process     process, process_name, process.name
  command     command, command_line, cmd
  bytes_in    bytes_in, bytes_received
  bytes_out   bytes_out, bytes_sent
  outcome     outcome, result, status
"""

from __future__ import annotations

from typing import Any

from ..normalize import NormalizedEvent, base_name, parse_utc, utc_now


def _first(mapping: dict, *names: str) -> Any:
    for name in names:
        if name in mapping and mapping[name] not in (None, ""):
            return mapping[name]
    return None


def _to_int(value: Any) -> int:
    if value in (None, ""):
        return 0
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        return 0


def event_from_mapping(
    mapping: dict,
    source: str,
    hostname: str | None = None,
    os_name: str | None = None,
) -> NormalizedEvent:
    """Build one NormalizedEvent from a flat mapping. Raises ValueError on no time."""
    timestamp = parse_utc(_first(mapping, "timestamp", "ts", "time", "@timestamp"))
    if timestamp is None:
        raise ValueError("record has no readable timestamp")
    event_type = _first(mapping, "event_type", "type", "event") or "generic_event"

    process_value = _first(mapping, "process", "process_name", "process.name")
    process_name = None
    nested_process = process_value if isinstance(process_value, dict) else None
    if nested_process is not None:
        process_name = nested_process.get("name")
    elif process_value is not None:
        process_name = str(process_value)

    network_value = _first(mapping, "network")
    network = network_value if isinstance(network_value, dict) else {}

    src_ip = _first(mapping, "src_ip", "source_ip", "src", "ip")
    dst_ip = _first(mapping, "dst_ip", "destination_ip", "dest", "destination")
    if src_ip is None:
        src_ip = network.get("src_ip")
    if dst_ip is None:
        dst_ip = network.get("dst_ip")

    host = _first(mapping, "hostname", "host", "computer") or hostname
    user = _first(mapping, "user", "username", "account")
    command = _first(mapping, "command_line", "command", "cmd")
    if command is None and nested_process:
        command = nested_process.get("command_line")
    dst_port_value = _first(mapping, "dst_port", "port") or network.get("dst_port")
    try:
        dst_port = int(dst_port_value) if dst_port_value not in (None, "") else None
    except (TypeError, ValueError):
        dst_port = None

    return NormalizedEvent(
        event_type=str(event_type),
        timestamp=timestamp,
        source=source,
        user=str(user) if user is not None else None,
        hostname=str(host) if host is not None else None,
        src_ip=str(src_ip) if src_ip is not None else None,
        dst_ip=str(dst_ip) if dst_ip is not None else None,
        dst_port=dst_port,
        protocol=str(_first(mapping, "protocol") or network.get("protocol") or "TCP"),
        bytes_in=_to_int(_first(mapping, "bytes_in", "bytes_received") or network.get("bytes_in")),
        bytes_out=_to_int(_first(mapping, "bytes_out", "bytes_sent") or network.get("bytes_out")),
        process_name=base_name(str(process_name)) if process_name else None,
        command_line=str(command) if command is not None else None,
        parent_process=(
            str(nested_process.get("parent")) if nested_process and nested_process.get("parent") else None
        ),
        outcome=(
            str(_first(mapping, "outcome", "result", "status"))
            if _first(mapping, "outcome", "result", "status") is not None
            else None
        ),
        os_name=os_name,
        raw={"record": mapping},
    )


def fallback_timestamp(now=None):
    return now or utc_now()
