"""Generic CSV parser: a header row and one record per line.

Column names follow the aliases in ``generic.py``. Example::

    timestamp,event_type,username,hostname,src_ip,process_name,command_line,outcome
    2026-12-15T07:10:00Z,login,alice,ws-07,10.0.0.7,,,success
    2026-12-15T07:11:00Z,process_start,alice,ws-07,,powershell.exe,powershell -enc AAA,success
"""

from __future__ import annotations

import csv
import io
from typing import Iterable

from ..normalize import NormalizedEvent
from .generic import event_from_mapping


def parse_csv(
    text: str,
    source: str = "csv",
    hostname: str | None = None,
    os_name: str | None = None,
) -> tuple[list[NormalizedEvent], int]:
    """Parse CSV text. Returns ``(events, skipped_rows)``.

    A row without a readable timestamp is skipped and counted, not fatal.
    """
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        return [], 0
    events: list[NormalizedEvent] = []
    skipped = 0
    for row in reader:
        cleaned = {
            (key or "").strip(): (value.strip() if isinstance(value, str) else value)
            for key, value in row.items()
            if key is not None
        }
        if not any(cleaned.values()):
            continue
        try:
            events.append(
                event_from_mapping(cleaned, source=source, hostname=hostname, os_name=os_name)
            )
        except (ValueError, TypeError):
            skipped += 1
    return events, skipped


def parse_csv_lines(
    lines: Iterable[str],
    source: str = "csv",
    hostname: str | None = None,
    os_name: str | None = None,
) -> tuple[list[NormalizedEvent], int]:
    return parse_csv("".join(lines), source=source, hostname=hostname, os_name=os_name)
