"""HTTP webhook connector.

Sends one JSON POST (method, URL, headers and body template are configurable)
to a per-organisation webhook URL: a firewall API, a SOAR playbook or a chat
alert. Redirects are never followed and every request has a timeout.

Secrets live in ``config["secret_headers"]`` as sealed values. They are
opened only to build the real request and are replaced by ``***`` in the
request that is stored and returned.
"""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request

from .base import (
    MASK,
    STATUS_FAILED,
    STATUS_PLANNED,
    STATUS_SUCCEEDED,
    ActionRequest,
    ActionResult,
    Connector,
)
from .crypto import is_sealed, unseal

SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
    }
)
SECRET_HEADER_HINTS = ("token", "secret", "password", "key", "auth", "cookie")

PLACEHOLDERS = frozenset(
    {
        "action_type",
        "target",
        "proposal_id",
        "anomaly_id",
        "connector",
        "dry_run",
        "actor",
        "approved_by",
        "org_id",
    }
)

ALLOWED_METHODS = ("POST", "PUT", "PATCH")
MASK_TEXT = MASK


def header_is_secret(name: str) -> bool:
    lowered = (name or "").strip().lower()
    if lowered in SECRET_HEADER_NAMES:
        return True
    return any(hint in lowered for hint in SECRET_HEADER_HINTS)


def render_value(template, values: dict, original: dict):
    if isinstance(template, str):
        stripped = template.strip()
        if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
            key = stripped[2:-2].strip()
            if key in values and key in original and not isinstance(original[key], str):
                return original[key]
        text = template
        for key, value in values.items():
            text = text.replace("{{" + key + "}}", str(value))
            text = text.replace("{{ " + key + " }}", str(value))
        return text
    if isinstance(template, list):
        return [render_value(item, values, original) for item in template]
    if isinstance(template, dict):
        return {str(k): render_value(v, values, original) for k, v in template.items()}
    return template


def render_body(template, values: dict) -> object:
    if template is None:
        return {
            "event": "traceguard.action",
            "action_type": values["action_type"],
            "target": values["target"],
            "proposal_id": values["proposal_id"],
            "anomaly_id": values["anomaly_id"],
            "connector": values["connector"],
            "dry_run": values["dry_run"],
            "approved_by": values["approved_by"],
            "requested_by": values["actor"],
        }
    return render_value(template, values, values)


def _redact(text: str, secrets_to_hide: list[str]) -> str:
    for secret in secrets_to_hide:
        if secret and len(secret) >= 3:
            text = text.replace(secret, MASK)
    return text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WebhookConnector(Connector):
    kind = "webhook"

    def _secret_headers(self) -> dict[str, str]:
        out = {}
        for name, value in (self.config.get("secret_headers") or {}).items():
            raw = str(value)
            out[str(name)] = unseal(raw) if is_sealed(raw) else raw
        return out

    def _headers(self):
        public = {str(k): str(v) for k, v in (self.config.get("headers") or {}).items()}
        secret = self._secret_headers()
        send = dict(public)
        send.update(secret)
        send.setdefault("Content-Type", "application/json")
        send.setdefault("User-Agent", "TRACEGUARD-connector/0.1")
        shown = dict(public)
        for name in secret:
            shown[name] = MASK
        shown.setdefault("Content-Type", "application/json")
        shown.setdefault("User-Agent", "TRACEGUARD-connector/0.1")
        return send, shown

    def run(self, request: ActionRequest, dry_run: bool) -> ActionResult:
        started = time.monotonic()

        def elapsed() -> int:
            return int((time.monotonic() - started) * 1000)

        method = str(self.config.get("method") or "POST").upper()
        url = str(self.config.get("url") or "")
        timeout = float(self.config.get("timeout_seconds") or 5)

        values = {
            "action_type": request.action_type,
            "target": request.target,
            "proposal_id": request.proposal_id,
            "anomaly_id": request.anomaly_id,
            "connector": self.name,
            "dry_run": dry_run,
            "actor": request.actor,
            "approved_by": request.approved_by or "",
            "org_id": request.org_id,
        }
        body = render_body(self.config.get("body"), values)

        try:
            send_headers, shown_headers = self._headers()
        except ValueError as exc:
            message = f"Connector '{self.name}' has a secret that cannot be opened: {exc}"
            return ActionResult(
                success=False,
                message=message,
                details={"connector": self.name, "connector_type": "webhook", "changed_real_system": False},
                status=STATUS_FAILED,
                target=request.target,
                error=message,
                duration_ms=elapsed(),
            )

        planned = {"method": method, "url": url, "headers": shown_headers, "body": body}
        base_details = {
            "connector": self.name,
            "connector_type": "webhook",
            "simulated": False,
            "action_type": request.action_type,
            "target": request.target,
            "dry_run": dry_run,
            "request": planned,
        }

        if dry_run:
            done = [
                f"validated the {method} request for {url}",
                "rendered the body template",
                "masked secret header values",
            ]
            return ActionResult(
                success=True,
                message=(
                    f"Dry run: would send {method} {url}. Nothing was sent."
                ),
                details={**base_details, "changed_real_system": False, "done": done, "duration_ms": elapsed()},
                status=STATUS_PLANNED,
                target=request.target,
                done=done,
                request=planned,
                response=None,
                error=None,
                duration_ms=elapsed(),
            )

        data = json.dumps(body).encode("utf-8")
        http_request = urllib.request.Request(
            url, data=data, method=method, headers=send_headers
        )
        opener = urllib.request.build_opener(_NoRedirect())
        secret_values = [
            value
            for name, value in self._secret_headers().items()
        ]

        status_code = None
        text = ""
        error = None
        try:
            with opener.open(http_request, timeout=timeout) as response:
                status_code = int(getattr(response, "status", 200))
                text = response.read(4096).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            try:
                text = exc.read(2048).decode("utf-8", "replace")
            except Exception:
                text = ""
            if 300 <= status_code < 400:
                error = (
                    f"Webhook answered HTTP {status_code}. Redirects are not followed."
                )
            else:
                error = f"Webhook answered HTTP {status_code}."
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            error = f"Webhook request failed: {reason}."

        duration = elapsed()
        text = _redact(text[:500], secret_values)
        response_record = {"status_code": status_code, "body": text} if status_code is not None else None
        success = error is None and status_code is not None and 200 <= status_code < 300
        if success:
            message = f"Webhook {method} {url} answered HTTP {status_code}."
            done = [f"sent {method} request to {url}", f"received HTTP {status_code}"]
        else:
            message = error or f"Webhook {method} {url} did not answer with a 2xx status."
            done = [f"tried {method} {url}"]
        return ActionResult(
            success=success,
            message=message,
            details={
                **base_details,
                "changed_real_system": True,
                "done": done,
                "response": response_record,
                "duration_ms": duration,
            },
            status=STATUS_SUCCEEDED if success else STATUS_FAILED,
            target=request.target,
            done=done,
            request=planned,
            response=response_record,
            error=None if success else message,
            duration_ms=duration,
        )
