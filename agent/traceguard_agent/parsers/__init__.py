"""Parsers: one module per log source type.

  linux_auth       - Linux /var/log/auth.log or /var/log/secure (syslog lines)
  windows_security - Windows Security event log (wevtutil XML)
  generic_json     - one JSON object per line
  generic_csv      - CSV with a header row

Every parser returns ``NormalizedEvent`` objects (see ``normalize.py``).
"""

from .generic_csv import parse_csv
from .generic_json import parse_json_line
from .linux_auth import parse_auth_lines, parse_auth_line
from .windows_security import (
    WindowsLogUnavailable,
    parse_event_xml,
    parse_security_xml,
    read_windows_security,
)

PARSER_TYPES = (
    "linux_auth",
    "windows_security",
    "json_lines",
    "csv",
)

__all__ = [
    "PARSER_TYPES",
    "WindowsLogUnavailable",
    "parse_auth_line",
    "parse_auth_lines",
    "parse_csv",
    "parse_event_xml",
    "parse_json_line",
    "parse_security_xml",
    "read_windows_security",
]
