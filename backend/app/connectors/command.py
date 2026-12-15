"""Local command connector.

Runs one command from a fixed allowlist template. The target is passed as
one argv element; there is no shell, no ``shell=True`` and no text
substitution of user input. Output is captured, the run has a timeout, and
the connector is disabled unless an owner turns it on.
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass

from .base import (
    STATUS_FAILED,
    STATUS_PLANNED,
    STATUS_SUCCEEDED,
    ActionRequest,
    ActionResult,
    Connector,
)

TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@\\+-]{0,255}$")

MAX_OUTPUT_CHARS = 1000


@dataclass(frozen=True)
class CommandTemplate:
    key: str
    description: str
    argv: tuple[str, ...]


COMMAND_TEMPLATES = {
    "echo": CommandTemplate(
        key="echo",
        description="Print the target to standard output (a safe local test).",
        argv=(
            "{python}",
            "-c",
            "import sys; sys.stdout.write(sys.argv[1])",
            "{target}",
        ),
    ),
    "resolve_host": CommandTemplate(
        key="resolve_host",
        description="Resolve a host name or IP address to an IPv4 address.",
        argv=(
            "{python}",
            "-c",
            "import socket, sys; print(socket.gethostbyname(sys.argv[1]))",
            "{target}",
        ),
    ),
}


def build_argv(template, target):
    return [
        part.replace("{python}", sys.executable).replace("{target}", target)
        for part in template.argv
    ]


def target_problem(target):
    if not isinstance(target, str) or not target:
        return "The target is empty."
    if target.startswith("-"):
        return "The target must not start with '-'."
    if not TARGET_RE.match(target):
        return (
            "The target contains characters that are not allowed for a command "
            "connector (use letters, digits and . _ : / @ \\ + - only)."
        )
    return None


class CommandConnector(Connector):
    kind = "command"

    def run(self, request, dry_run):
        started = time.monotonic()

        def elapsed():
            return int((time.monotonic() - started) * 1000)

        key = str(self.config.get("template") or "")
        template = COMMAND_TEMPLATES.get(key)
        timeout = float(self.config.get("timeout_seconds") or 10)

        def failed(message):
            done = [f"refused template '{key or '(none)'}'"]
            return ActionResult(
                success=False,
                message=message,
                details={
                    "connector": self.name,
                    "connector_type": "command",
                    "simulated": False,
                    "action_type": request.action_type,
                    "target": request.target,
                    "dry_run": dry_run,
                    "changed_real_system": False,
                    "done": done,
                },
                status=STATUS_FAILED,
                target=request.target,
                done=done,
                error=message,
                duration_ms=elapsed(),
            )

        if template is None:
            allowed = ", ".join(sorted(COMMAND_TEMPLATES))
            return failed(
                f"Command template '{key}' is not in the allowlist. Allowed templates: {allowed}."
            )

        problem = target_problem(request.target)
        if problem is not None:
            return failed(f"Command connector refused the target: {problem}")

        argv = build_argv(template, request.target)
        planned = {
            "template": template.key,
            "argv": argv,
            "timeout_seconds": timeout,
            "shell": False,
        }
        base_details = {
            "connector": self.name,
            "connector_type": "command",
            "simulated": False,
            "action_type": request.action_type,
            "target": request.target,
            "dry_run": dry_run,
            "request": planned,
        }

        if dry_run:
            done = [
                f"checked that template '{template.key}' is in the allowlist",
                "checked the target and built the argv list without a shell",
            ]
            return ActionResult(
                success=True,
                message=(
                    f"Dry run: would run template '{template.key}' with target "
                    f"'{request.target}'. Nothing was executed."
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

        command = argv
        timeout_error = f"Command template '{template.key}' timed out after {timeout:g} seconds."
        try:
            proc = subprocess.run(
                command,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            duration = elapsed()
            return ActionResult(
                success=False,
                message=timeout_error,
                details={
                    **base_details,
                    "changed_real_system": True,
                    "done": [f"started template '{template.key}'"],
                    "duration_ms": duration,
                },
                status=STATUS_FAILED,
                target=request.target,
                done=[f"started template '{template.key}'"],
                request=planned,
                response=None,
                error=timeout_error,
                duration_ms=duration,
            )
        except (OSError, ValueError) as exc:
            message = f"Command template '{template.key}' could not start: {exc}"
            duration = elapsed()
            return ActionResult(
                success=False,
                message=message,
                details={
                    **base_details,
                    "changed_real_system": False,
                    "done": [],
                    "duration_ms": duration,
                },
                status=STATUS_FAILED,
                target=request.target,
                done=[],
                request=planned,
                response=None,
                error=message,
                duration_ms=duration,
            )

        duration = elapsed()
        stdout = (proc.stdout or "")[:MAX_OUTPUT_CHARS]
        stderr = (proc.stderr or "")[:MAX_OUTPUT_CHARS]
        response = {"returncode": proc.returncode, "stdout": stdout, "stderr": stderr}
        success = proc.returncode == 0
        done = [
            f"ran template '{template.key}' without a shell",
            f"exit code {proc.returncode}",
        ]
        if success:
            message = f"Command template '{template.key}' exited with code 0."
        else:
            tail = (stderr or stdout).strip()
            message = f"Command template '{template.key}' exited with code {proc.returncode}."
            if tail:
                message += f" {tail[:300]}"
        return ActionResult(
            success=success,
            message=message,
            details={
                **base_details,
                "changed_real_system": True,
                "done": done,
                "response": response,
                "duration_ms": duration,
            },
            status=STATUS_SUCCEEDED if success else STATUS_FAILED,
            target=request.target,
            done=done,
            request=planned,
            response=response,
            error=None if success else message,
            duration_ms=duration,
        )
