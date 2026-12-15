"""Application settings."""

import os

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").strip().lower()
IS_PRODUCTION = ENVIRONMENT == "production"

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://traceguard:traceguard@localhost:5432/traceguard",
)

DEFAULT_WINDOW_HOURS = int(os.getenv("TRACEGUARD_WINDOW_HOURS", "24"))

EXECUTION_DRY_RUN = os.getenv("EXECUTION_DRY_RUN", "true").strip().lower() not in {
    "0", "false", "no", "off",
}

CONNECTOR_SECRET_KEY = os.getenv("CONNECTOR_SECRET_KEY", "") or os.getenv("SECRET_KEY", "")
CONNECTOR_KEY_FILE = os.getenv(
    "CONNECTOR_KEY_FILE",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".connector.key"),
)


def _int_env(name, default):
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
LOGIN_RATE_LIMIT_PER_MINUTE = _int_env("LOGIN_RATE_LIMIT_PER_MINUTE", 30)
INVITE_EXPIRE_HOURS = _int_env("INVITE_EXPIRE_HOURS", 72)
DEMO_OWNER_EMAIL = os.getenv("DEMO_OWNER_EMAIL", "owner@demo.traceguard.local")
DEMO_OWNER_PASSWORD = os.getenv("DEMO_OWNER_PASSWORD", "")
DEMO_ORG_NAME = os.getenv("DEMO_ORG_NAME", "TRACEGUARD Demo")
DEMO_ORG_SLUG = os.getenv("DEMO_ORG_SLUG", "demo")

SECRET_KEY = os.getenv("SECRET_KEY", "")
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
DOCS_ENABLED = os.getenv("DOCS_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
if not IS_PRODUCTION and not DOCS_ENABLED and os.getenv("DOCS_ENABLED") is None:
    DOCS_ENABLED = True

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = _int_env("SMTP_PORT", 587)
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").strip().lower() not in {"0", "false", "no", "off"}

EXAMPLE_SECRETS = {
    "change-me",
    "change-me-to-a-long-random-string",
    "traceguard-test-connector-key",
    "your-secret-here",
}


def validate_production():
    if not IS_PRODUCTION:
        return
    problems = []
    if not DATABASE_URL or DATABASE_URL.startswith("sqlite"):
        problems.append("DATABASE_URL must point at PostgreSQL in production")
    if "traceguard:traceguard@" in DATABASE_URL:
        problems.append("DATABASE_URL still uses the default dev password")
    if not (SECRET_KEY or CONNECTOR_SECRET_KEY):
        problems.append("SECRET_KEY or CONNECTOR_SECRET_KEY must be set")
    for value in (SECRET_KEY, CONNECTOR_SECRET_KEY):
        if value and value in EXAMPLE_SECRETS:
            problems.append("a secret is still set to an example value")
            break
    if not CORS_ORIGINS:
        problems.append("CORS_ORIGINS must be set to the public domain")
    if problems:
        raise RuntimeError(
            "Refusing to start in production: " + "; ".join(problems)
        )


APP_NAME = "TRACEGUARD API"
APP_VERSION = "0.1.0"
