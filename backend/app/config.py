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


def _int_env(name: str, default: int) -> int:
    """Read a positive integer setting; fall back to the default on bad input."""
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value > 0 else default


# --- Sessions ---------------------------------------------------------------
# An idle session ends after SESSION_IDLE_HOURS without a request. A session
# also ends after SESSION_MAX_HOURS, however active it is.
SESSION_IDLE_HOURS = _int_env("SESSION_IDLE_HOURS", 12)
SESSION_MAX_HOURS = _int_env("SESSION_MAX_HOURS", 168)  # 7 days

# --- Login lockout ----------------------------------------------------------
# After LOGIN_MAX_FAILURES failed sign-ins within LOGIN_ATTEMPT_WINDOW_MINUTES,
# the email (and the IP) is locked for LOGIN_LOCKOUT_MINUTES.
LOGIN_MAX_FAILURES = _int_env("LOGIN_MAX_FAILURES", 5)
LOGIN_ATTEMPT_WINDOW_MINUTES = _int_env("LOGIN_ATTEMPT_WINDOW_MINUTES", 15)
LOGIN_LOCKOUT_MINUTES = _int_env("LOGIN_LOCKOUT_MINUTES", 15)

# --- Invites ----------------------------------------------------------------
# How long a one-time set-password link stays valid.
INVITE_EXPIRE_HOURS = _int_env("INVITE_EXPIRE_HOURS", 72)

# --- Demo seed --------------------------------------------------------------
# The demo owner email created by ``python -m app.seed``. The password is
# generated and printed once, unless DEMO_OWNER_PASSWORD is set.
DEMO_OWNER_EMAIL = os.getenv("DEMO_OWNER_EMAIL", "owner@demo.traceguard.local")
DEMO_OWNER_PASSWORD = os.getenv("DEMO_OWNER_PASSWORD", "")
DEMO_ORG_NAME = os.getenv("DEMO_ORG_NAME", "TRACEGUARD Demo")
DEMO_ORG_SLUG = os.getenv("DEMO_ORG_SLUG", "demo")

APP_NAME = "TRACEGUARD API"
APP_VERSION = "0.1.0"
