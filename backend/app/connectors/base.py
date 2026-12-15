"""Connector interface and result object for real containment actions.

``Connector.run`` is the one method that runs an action. The result object
:class:`ActionResult` carries everything the execution record and the
append-only audit need: status, target, what was done, the request, the
response, the error and the duration.

The old names (:class:`ActionExecutor`, :class:`ActionResult`,
:class:`ExecutorError`) are still used by ``app.execution`` and the tests.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

ACTION_TYPES = (
    "isolate_host",
    "disable_user",
    "block_destination",
    "kill_process",
    "force_password_reset",
    "investigate_entity",
)

STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"
STATUS_PLANNED = "planned"

MASK = "***"


class ExecutorError(RuntimeError):
    """Raised by an executor or connector when an action cannot be carried out."""


@dataclass(frozen=True)
class ActionResult:
    success: bool
    message: str
    details: dict = field(default_factory=dict)
    status: str = STATUS_SUCCEEDED
    target: str = ""
    done: list[str] = field(default_factory=list)
    request: dict | None = None
    response: dict | None = None
    error: str | None = None
    duration_ms: int = 0


@dataclass(frozen=True)
class ActionRequest:
    action_type: str
    target: str
    proposal_id: int = 0
    anomaly_id: int = 0
    org_id: int = 0
    actor: str = ""
    approved_by: str | None = None


class ActionExecutor(ABC):
    name: str = "executor"
    kind: str = "simulated"

    @abstractmethod
    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult:
        """Run one action and return its result."""

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "simulated": self.kind == "simulated"}


class Connector(ActionExecutor):
    def __init__(self, name: str, config: dict | None = None) -> None:
        self.name = name
        self.kind = "connector"
        self.config = dict(config or {})

    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult:
        return self.run(ActionRequest(action_type=action_type, target=target), dry_run)

    @abstractmethod
    def run(self, request: ActionRequest, dry_run: bool) -> ActionResult:
        """Run one action (or plan it when ``dry_run`` is true)."""
