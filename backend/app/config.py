"""Application settings.

Settings come from environment variables so the same code runs in Docker
Compose and in local development. Defaults point at the Compose Postgres.
"""

import os

# SQLAlchemy URL. Compose overrides this with the "db" hostname.
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://traceguard:traceguard@localhost:5432/traceguard",
)

# How many hours of activity one engine anomaly may cover. Used for display
# windows only; the engine scores each event against the global baseline.
DEFAULT_WINDOW_HOURS = int(os.getenv("TRACEGUARD_WINDOW_HOURS", "24"))

# Execution mode for approved actions. The executor never touches the real
# network or a real account, so this flag says how the simulation is labelled:
#
#   true  (default) - dry run: report what would happen, change nothing
#   false           - simulated "real" run: still simulated, but recorded as
#                     an action that an analyst asked to carry out
#
# No value here makes TRACEGUARD reach a real host or account.
EXECUTION_DRY_RUN = os.getenv("EXECUTION_DRY_RUN", "true").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}

APP_NAME = "TRACEGUARD API"
APP_VERSION = "0.1.0"
