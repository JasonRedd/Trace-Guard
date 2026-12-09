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

APP_NAME = "TRACEGUARD API"
APP_VERSION = "0.1.0"
