"""Agent config file: load and check one JSON file.

Example (also in ``agent/config.example.json``)::

    {
      "api_base_url": "http://localhost:8000",
      "api_key": "tg_paste_your_key_here",
      "batch_size": 50,
      "poll_interval_seconds": 30,
      "heartbeat_interval_seconds": 300,
      "state_dir": "state",
      "sources": [
        {"name": "linux-auth", "type": "linux_auth", "path": "/var/log/auth.log"}
      ]
    }
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

from .parsers import PARSER_TYPES

FILE_SOURCE_TYPES = ("linux_auth", "json_lines", "csv")


class ConfigError(ValueError):
    """The config file is missing a value or has a wrong value."""


@dataclass
class SourceConfig:
    name: str
    type: str
    path: str | None = None
    max_events: int = 200
    # Fixed host/OS labels for sources whose records have no host name
    # (generic JSON and CSV). Empty means "use the agent host name".
    hostname: str | None = None
    os_name: str | None = None
    kind: str = "file"  # file or windows_security


@dataclass
class AgentConfig:
    api_base_url: str
    api_key: str
    sources: list[SourceConfig] = field(default_factory=list)
    batch_size: int = 50
    poll_interval_seconds: float = 30.0
    heartbeat_interval_seconds: float = 300.0
    state_dir: str = "state"
    hostname: str | None = None
    os_name: str | None = None


def _positive(value: Any, name: str, default):
    if value is None:
        return default
    try:
        number = type(default)(value)
    except (TypeError, ValueError) as error:
        raise ConfigError(f"'{name}' must be a number.") from error
    if number <= 0:
        raise ConfigError(f"'{name}' must be greater than zero.")
    return number


def load_config(path: str | os.PathLike) -> AgentConfig:
    """Read and check the JSON config file. Raises ConfigError with a clear text."""
    try:
        with open(path, "r", encoding="utf-8") as stream:
            data = json.load(stream)
    except FileNotFoundError as error:
        raise ConfigError(f"Config file not found: {path}") from error
    except json.JSONDecodeError as error:
        raise ConfigError(f"Config file is not valid JSON ({path}): {error.msg}") from error
    if not isinstance(data, dict):
        raise ConfigError("Config file must contain one JSON object.")

    base_url = str(data.get("api_base_url") or "").strip().rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        raise ConfigError("'api_base_url' must start with http:// or https://")
    api_key = str(data.get("api_key") or "").strip()
    if not api_key or api_key.startswith("tg_paste"):
        raise ConfigError(
            "'api_key' is empty or still the example. Copy the key shown once "
            "when you created it on the Data sources screen."
        )

    raw_sources = data.get("sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise ConfigError("'sources' must be a list with at least one source.")
    sources: list[SourceConfig] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_sources):
        if not isinstance(item, dict):
            raise ConfigError(f"Source {index + 1} must be a JSON object.")
        kind = str(item.get("type") or "").strip()
        if kind not in PARSER_TYPES:
            allowed = ", ".join(PARSER_TYPES)
            raise ConfigError(
                f"Source {index + 1} has type '{kind}'. Allowed types: {allowed}."
            )
        name = str(item.get("name") or f"{kind}-{index + 1}").strip()
        if name in seen:
            raise ConfigError(f"Source name '{name}' is used twice. Give each source its own name.")
        seen.add(name)
        source = SourceConfig(
            name=name,
            type=kind,
            max_events=int(_positive(item.get("max_events"), "max_events", 200)),
            hostname=(str(item["hostname"]).strip() if item.get("hostname") else None),
            os_name=(str(item["os_name"]).strip() if item.get("os_name") else None),
        )
        if kind == "windows_security":
            source.kind = "windows_security"
        else:
            path_value = str(item.get("path") or "").strip()
            if not path_value:
                raise ConfigError(f"Source '{name}' needs a 'path'.")
            source.path = os.path.expanduser(path_value)
        sources.append(source)

    return AgentConfig(
        api_base_url=base_url,
        api_key=api_key,
        sources=sources,
        batch_size=int(_positive(data.get("batch_size"), "batch_size", 50)),
        poll_interval_seconds=float(
            _positive(data.get("poll_interval_seconds"), "poll_interval_seconds", 30.0)
        ),
        heartbeat_interval_seconds=float(
            _positive(
                data.get("heartbeat_interval_seconds"), "heartbeat_interval_seconds", 300.0
            )
        ),
        state_dir=os.path.expanduser(str(data.get("state_dir") or "state")),
        hostname=(str(data["hostname"]).strip() if data.get("hostname") else None),
        os_name=(str(data["os_name"]).strip() if data.get("os_name") else None),
    )
