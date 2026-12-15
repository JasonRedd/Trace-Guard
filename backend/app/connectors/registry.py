"""Connector configuration rules, secret handling and the connector factory.

Stored config is validated here before it is saved. Webhook secrets are
sealed (see :mod:`app.connectors.crypto`) and :func:`public_config` removes
them, so an API response never holds a secret value.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from .. import config as app_config
from .base import MASK, Connector
from .command import COMMAND_TEMPLATES, CommandConnector
from .crypto import is_sealed, seal
from .webhook import (
    ALLOWED_METHODS,
    PLACEHOLDERS,
    WebhookConnector,
    header_is_secret,
)

CONNECTOR_TYPES = ("webhook", "command")

_PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
MAX_HEADERS = 20
MAX_HEADER_VALUE = 2000
MAX_BODY_BYTES = 16_000


class ConnectorConfigError(ValueError):
    """The connector config is not valid. The API turns this into a 400."""


def _as_positive_number(value, default, minimum, maximum, label):
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConnectorConfigError(f"{label} must be a number between {minimum:g} and {maximum:g}.")
    number = float(value)
    if number < minimum or number > maximum:
        raise ConnectorConfigError(f"{label} must be between {minimum:g} and {maximum:g} seconds.")
    return int(number) if number == int(number) else number


def _header_map(raw, label):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConnectorConfigError(f"{label} must be an object of header name and value pairs.")
    if len(raw) > MAX_HEADERS:
        raise ConnectorConfigError(f"{label} can have at most {MAX_HEADERS} headers.")
    out = {}
    for name, value in raw.items():
        key = str(name).strip()
        if not _HEADER_NAME_RE.match(key):
            raise ConnectorConfigError(
                f"Header name '{name}' is not valid. Use letters, digits and '-'."
            )
        text = str(value)
        if len(text) > MAX_HEADER_VALUE:
            raise ConnectorConfigError(f"Header '{key}' is too long.")
        if "\n" in text or "\r" in text:
            raise ConnectorConfigError(f"Header '{key}' must not contain a line break.")
        out[key] = text
    return out


def _check_placeholders(value):
    if isinstance(value, str):
        for name in _PLACEHOLDER_RE.findall(value):
            if name not in PLACEHOLDERS:
                allowed = ", ".join(sorted(PLACEHOLDERS))
                raise ConnectorConfigError(
                    f"Unknown body placeholder '{{{{{name}}}}}'. Allowed: {allowed}."
                )
    elif isinstance(value, list):
        for item in value:
            _check_placeholders(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_placeholders(key)
            _check_placeholders(item)


def _normalise_webhook(config, existing):
    url = str(config.get("url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConnectorConfigError(
            "A webhook connector needs a URL that starts with http:// or https://."
        )
    if "secret" in url.lower() or parsed.password is not None:
        raise ConnectorConfigError(
            "Do not put a password or secret in the webhook URL. Use a secret header."
        )

    method = str(config.get("method") or "POST").strip().upper()
    if method not in ALLOWED_METHODS:
        raise ConnectorConfigError(
            f"Webhook method must be one of: {', '.join(ALLOWED_METHODS)}."
        )

    timeout = _as_positive_number(
        config.get("timeout_seconds"), 5, 1, 30, "Webhook timeout_seconds"
    )

    headers = _header_map(config.get("headers"), "headers")
    secret_headers = _header_map(config.get("secret_headers"), "secret_headers")

    public_headers = {}
    for name, value in headers.items():
        if header_is_secret(name):
            secret_headers.setdefault(name, value)
        else:
            public_headers[name] = value

    if "secret_headers" in config:
        stored_secrets = {
            name: value if is_sealed(value) else seal(value)
            for name, value in secret_headers.items()
        }
    else:
        stored_secrets = dict((existing or {}).get("secret_headers") or {})
        for name, value in secret_headers.items():
            stored_secrets.setdefault(name, seal(value))

    body = config.get("body")
    if "body" in config:
        if body is not None and not isinstance(body, (dict, list, str)):
            raise ConnectorConfigError("body must be a JSON object, array or text template.")
        if body is not None:
            _check_placeholders(body)
            try:
                encoded = json.dumps(body)
            except (TypeError, ValueError) as exc:
                raise ConnectorConfigError(f"body is not valid JSON: {exc}") from exc
            if len(encoded.encode("utf-8")) > MAX_BODY_BYTES:
                raise ConnectorConfigError("body template is too large (16 KB at most).")
        stored_body = body
    else:
        stored_body = (existing or {}).get("body")

    return {
        "url": url,
        "method": method,
        "headers": public_headers,
        "secret_headers": stored_secrets,
        "body": stored_body,
        "timeout_seconds": timeout,
    }


def _normalise_command(config, existing):
    template = str(config.get("template") or "").strip()
    if template not in COMMAND_TEMPLATES:
        allowed = ", ".join(sorted(COMMAND_TEMPLATES))
        raise ConnectorConfigError(
            f"Unknown command template '{template}'. Allowed templates: {allowed}."
        )
    timeout = _as_positive_number(
        config.get("timeout_seconds"), 10, 1, 60, "Command timeout_seconds"
    )
    return {"template": template, "timeout_seconds": timeout}


def normalise_config(connector_type, config, existing=None):
    if connector_type not in CONNECTOR_TYPES:
        raise ConnectorConfigError(
            f"Connector type must be one of: {', '.join(CONNECTOR_TYPES)}."
        )
    if config is None:
        config = {}
    if not isinstance(config, dict):
        raise ConnectorConfigError("config must be an object.")
    existing = existing or {}
    if connector_type == "webhook":
        return _normalise_webhook(config, existing)
    return _normalise_command(config, existing)


def public_config(row):
    stored = dict(getattr(row, "config", None) or {})
    if getattr(row, "type", "") == "webhook":
        secrets_map = stored.get("secret_headers") or {}
        return {
            "url": stored.get("url", ""),
            "method": stored.get("method", "POST"),
            "headers": stored.get("headers") or {},
            "body": stored.get("body"),
            "timeout_seconds": stored.get("timeout_seconds", 5),
            "secret_header_names": sorted(secrets_map),
            "has_secret": bool(secrets_map),
        }
    return stored


def build_connector(row):
    name = getattr(row, "name", "connector")
    config = dict(getattr(row, "config", None) or {})
    kind = getattr(row, "type", "")
    if kind == "webhook":
        return WebhookConnector(name, config)
    if kind == "command":
        return CommandConnector(name, config)
    raise ConnectorConfigError(f"Unknown connector type '{kind}'.")


def connector_dry_run(connector_row, requested):
    if requested is True:
        return True
    if getattr(connector_row, "dry_run", True):
        return True
    if app_config.EXECUTION_DRY_RUN:
        return True
    return False


__all__ = [
    "CONNECTOR_TYPES",
    "ConnectorConfigError",
    "MASK",
    "build_connector",
    "connector_dry_run",
    "normalise_config",
    "public_config",
]
