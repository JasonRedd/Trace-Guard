"""Application settings.

Settings come from environment variables so the same code runs in Docker
Compose and in local development. Defaults point at the Compose Postgres.
"""

import os

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://traceguard:traceguard@localhost:5432/traceguard",
)

DEFAULT_WINDOW_HOURS = int(os.getenv("TRACEGUARD_WINDOW_HOURS", "24"))

EXECUTION_DRY_RUN = os.getenv("EXECUTION_DRY_RUN", "true").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}

CONNECTOR_SECRET_KEY = os.getenv("CONNECTOR_SECRET_KEY", "")
CONNECTOR_KEY_FILE = os.getenv(
    "CONNECTOR_KEY_FILE",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".connector.key"),
)


def _int_env(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value > 0 else default


SESSION_IDLE_HOURS = _int_env("SESSION_IDLE_HOURS", 12)
SESSION_MAX_HOURS = _int_env("SESSION_MAX_HOURS", 168)

LOGIN_MAX_FAILURES = _int_env("LOGIN_MAX_FAILURES", 5)
LOGIN_ATTEMPT_WINDOW_MINUTES = _int_env("LOGIN_ATTEMPT_WINDOW_MINUTES", 15)
LOGIN_LOCKOUT_MINUTES = _int_env("LOGIN_LOCKOUT_MINUTES", 15)

INVITE_EXPIRE_HOURS = _int_env("INVITE_EXPIRE_HOURS", 72)

DEMO_OWNER_EMAIL = os.getenv("DEMO_OWNER_EMAIL", "owner@demo.traceguard.local")
DEMO_OWNER_PASSWORD = os.getenv("DEMO_OWNER_PASSWORD", "")
DEMO_ORG_NAME = os.getenv("DEMO_ORG_NAME", "TRACEGUARD Demo")
DEMO_ORG_SLUG = os.getenv("DEMO_ORG_SLUG", "demo")

APP_NAME = "TRACEGUARD API"
APP_VERSION = "0.1.0"
