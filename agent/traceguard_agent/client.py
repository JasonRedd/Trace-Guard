"""HTTP client for the TRACEGUARD ingest API. Uses only urllib."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from typing import Any

from . import __version__


class ApiError(RuntimeError):
    """The API answered with an error status."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class AuthError(ApiError):
    """401 or 403: the key is missing, unknown, revoked or the org is off."""


class TransportError(RuntimeError):
    """The API could not be reached (network error or timeout)."""


def _detail(body: str, status: int) -> str:
    try:
        data: Any = json.loads(body)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict) and isinstance(data.get("detail"), str):
        return data["detail"]
    return f"HTTP {status}"


class IngestClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 20.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.agent_version = __version__

    def _post(self, path: str, body: Any) -> Any:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-API-Key": self.api_key,
                "User-Agent": f"traceguard-agent/{self.agent_version}",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
                try:
                    return json.loads(raw) if raw else {}
                except ValueError:
                    return {}
        except urllib.error.HTTPError as error:
            raw = ""
            try:
                raw = error.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            message = _detail(raw, error.code)
            if error.code in (401, 403):
                raise AuthError(error.code, message) from error
            raise ApiError(error.code, message) from error
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise TransportError(f"cannot reach {url}: {reason}") from error

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """POST a batch to /api/ingest. Returns the API answer."""
        return self._post("/api/ingest", events)

    def heartbeat(self, hostname: str, pending: int = 0) -> dict[str, Any]:
        """POST /api/ingest/heartbeat with the host name and agent version."""
        return self._post(
            "/api/ingest/heartbeat",
            {
                "hostname": hostname,
                "agent_version": self.agent_version,
                "pending": max(0, int(pending)),
            },
        )
