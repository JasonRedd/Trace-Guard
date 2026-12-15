"""Real-action connectors (Milestone 8).

A connector takes one approved containment action and acts on a real system:
a webhook POST (firewall API, SOAR, chat alert) or one fixed allowlisted
command. The default executor stays :class:`SimulatedExecutor`; a connector is
used only when an approved proposal is executed with a ``connector_id``.

Safety switches, all off by default
-----------------------------------
1. ``config.EXECUTION_DRY_RUN`` (environment variable) is ``true``. While it
   is true, no connector sends or runs anything: it validates the request and
   returns the exact request it would send.
2. Each connector row has its own ``dry_run`` flag (default ``true``).
3. Each connector row must be ``enabled`` (default ``false``). A command
   connector can be enabled only by an owner.
4. A command connector is used by an analyst only when ``allow_analysts`` is
   on for that connector.

A real request goes out only when all of these are true: the connector is
enabled, its ``dry_run`` is off, ``EXECUTION_DRY_RUN`` is false, and the
request did not ask for ``dry_run: true``.
"""

from .base import (
    ACTION_TYPES,
    ActionExecutor,
    ActionRequest,
    ActionResult,
    Connector,
    ExecutorError,
)
from .registry import (
    CONNECTOR_TYPES,
    MASK,
    ConnectorConfigError,
    build_connector,
    connector_dry_run,
    normalise_config,
    public_config,
)

__all__ = [
    "ACTION_TYPES",
    "ActionExecutor",
    "ActionRequest",
    "ActionResult",
    "CONNECTOR_TYPES",
    "Connector",
    "ConnectorConfigError",
    "ExecutorError",
    "MASK",
    "build_connector",
    "connector_dry_run",
    "normalise_config",
    "public_config",
]
