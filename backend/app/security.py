"""Password, token and lockout helpers.

Passwords are hashed with bcrypt (the maintained ``bcrypt`` package). A plain
password is never stored or logged. Session tokens, invite tokens and API keys
are random strings; only their SHA-256 hash is stored, so a database copy does
not give a working sign-in.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata

import bcrypt

# Bcrypt only looks at the first 72 bytes of a password.
MAX_PASSWORD_BYTES = 72
MIN_PASSWORD_LENGTH = 10

# Short list of the worst offenders (10 characters or more) plus common
# patterns. The check ignores case and the characters "!" and "1" at the end.
COMMON_PASSWORDS = frozenset(
    {
        "1234567890",
        "12345678910",
        "0123456789",
        "123123123",
        "1111111111",
        "0000000000",
        "password12",
        "password123",
        "password1234",
        "passw0rd123",
        "p@ssw0rd123",
        "p@ssword123",
        "qwertyuiop",
        "qwerty1234",
        "qwertyuiop1",
        "1q2w3e4r5t",
        "1qaz2wsx3edc",
        "abc1234567",
        "abcd123456",
        "a1b2c3d4e5",
        "letmein123",
        "letmein1234",
        "welcome123",
        "welcome1234",
        "welcome1",
        "admin12345",
        "admin123456",
        "administrator",
        "iloveyou12",
        "iloveyou123",
        "monkey1234",
        "football12",
        "football123",
        "baseball12",
        "sunshine12",
        "sunshine123",
        "princess12",
        "princess123",
        "superman12",
        "trustno1234",
        "changeme12",
        "changeme123",
        "secret1234",
        "default123",
        "test123456",
        "testtest12",
        "guest12345",
        "master1234",
        "dragon1234",
        "shadow1234",
        "michael123",
        "jordan1234",
        "mustang123",
        "batman1234",
        "starwars12",
        "whatever12",
        "freedom123",
        "hello12345",
        "login12345",
        "company123",
        "traceguard",
    }
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalize_email(value: str) -> str:
    """Emails are compared and stored in lowercase, without outer spaces."""
    return (value or "").strip().lower()


def is_valid_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value or "")) and len(value) <= 254


def password_problem(password: str) -> str | None:
    """Return a clear reason when a password is not allowed, else None."""
    if password is None or len(password) < MIN_PASSWORD_LENGTH:
        return (
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        return "Password is too long. Use 72 bytes or fewer."
    if not password.strip():
        return "Password must not be only spaces."

    # Fold common look-alike endings so "Password123!" is still caught.
    simplified = unicodedata.normalize("NFKC", password).lower()
    simplified = simplified.rstrip("!1.")
    simplified = simplified.replace("@", "a").replace("0", "o").replace("$", "s")
    if simplified in COMMON_PASSWORDS or password.lower() in COMMON_PASSWORDS:
        return "That password is too common. Choose a less predictable password."
    if len(set(password)) == 1:
        return "Password must not be one repeated character."
    return None


def hash_password(password: str) -> str:
    """Hash one password with bcrypt (random salt, cost 12)."""
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("ascii")


def verify_password(password: str, password_hash: str | None) -> bool:
    """Check one password against a stored hash. False when there is no hash."""
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def generate_token(prefix: str = "", nbytes: int = 32) -> str:
    """A random URL-safe secret. Only its hash is stored."""
    return f"{prefix}{secrets.token_urlsafe(nbytes)}"


def hash_token(token: str) -> str:
    """SHA-256 hex digest used as the stored lookup value for a token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def slugify(name: str) -> str:
    """A URL-safe organisation code made from a display name."""
    text = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return text[:80] or "org"


# A readable alphabet for generated demo passwords (no 0/O/1/l/I).
_DEMO_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def generate_password(length: int = 20) -> str:
    """A strong random password for the demo owner (printed once)."""
    groups = [
        secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"),
        secrets.choice("abcdefghijkmnopqrstuvwxyz"),
        secrets.choice("23456789"),
    ]
    groups += [secrets.choice(_DEMO_ALPHABET) for _ in range(length - 3)]
    secrets.SystemRandom().shuffle(groups)
    return "".join(groups)
