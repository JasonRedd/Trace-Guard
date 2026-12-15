"""Generic JSON-lines parser: one JSON object per line.

Every line can already look like the API event body, or use the aliases in
``generic.py``. A line that is not valid JSON, or has no readable timestamp,
is skipped (the agent logs the count of skipped lines).
"""

from __future__ import annotations

import json
from typing import Any

from ..normalize import NormalizedEvent
from .generic import event_from_mapping


class InvalidJSONLine(ValueError):
    """The line is not a JSON object."""


def parse_json_line(
    line: str,
    source: str = "json_lines",
    hostname: str | None = None,
    os_name: str | None = None,
) -> NormalizedEvent | None:
    """Parse one JSON line. Returns None when the line is blank or not an object.

    Raises ``InvalidJSONLine`` for bad JSON and ``ValueError`` when the object
    has no usable timestamp, so the caller can count and log skipped lines.
    """
    text = line.strip()
    if not text:
        return None
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as error:
        raise InvalidJSONLine(f"not valid JSON: {error.msg}") from error
    if not isinstance(data, dict):
        raise InvalidJSONLine("JSON line is not an object")
    return event_from_mapping(data, source=source, hostname=hostname, os_name=os_name)
