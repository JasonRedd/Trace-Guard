"""Accounts, sessions, roles and tenant scoping.

Every request that touches security data must prove who is calling:

* a signed-in user sends ``Authorization: Bearer <session token>``;
* the ingest route sends ``X-API-Key: <ingest key>`` instead.

The session token is random and only its SHA-256 hash is stored. A session
ends when the user logs out, after ``SESSION_IDLE_HOURS`` without a request,
or after ``SESSION_MAX_HOURS`` in total.

Roles, lowest to highest:

  viewer  - read only
  analyst - viewer + approve, reject, run actions and run the engine
  admin   - analyst + manage users, invites and ingest API keys
  owner   - admin + change the plan and delete the organisation

A role that is too low gets 403 with a clear message. An object that belongs
to another organisation is treated as missing (404), so ids do not leak.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from . import config
from .database import get_db
from .models import (
    IngestApiKey,
    LoginAttempt,
    Organisation,
    Session as UserSession,
    User,
    UserInvite,
    utcnow,
)
from .security import generate_token, hash_token, slugify

ROLES = ("viewer", "analyst", "admin", "owner")
ROLE_ORDER = {role: index for index, role in enumerate(ROLES)}

PERMISSIONS: dict[str, list[str]] = {
    "viewer": ["read"],
    "analyst": ["read", "decide", "execute", "run_engine"],
    "admin": [
        "read",
        "decide",
        "execute",
        "run_engine",
        "manage_users",
        "manage_ingest_keys",
    ],
    "owner": [
        "read",
        "decide",
        "execute",
        "run_engine",
        "manage_users",
        "manage_ingest_keys",
        "manage_org",
    ],
}


def permissions_for(role: str) -> list[str]:
    return list(PERMISSIONS.get(role, []))


def role_at_least(role: str, minimum: str) -> bool:
    return ROLE_ORDER.get(role, -1) >= ROLE_ORDER.get(minimum, len(ROLES))


def as_utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive times; treat them as UTC so both databases agree."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@dataclass
class AuthContext:
    """The caller of one request: signed-in user, organisation and session."""

    user: User
    org: Organisation
    session: UserSession
    token: str


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def unique_slug(db: Session, name: str) -> str:
    """A slug that is not taken yet: 'acme', 'acme-2', 'acme-3', ..."""
    base = slugify(name)
    candidate = base
    suffix = 2
    while db.scalar(select(Organisation.id).where(Organisation.slug == candidate)):
        candidate = f"{base}-{suffix}"
        suffix += 1
    return candidate


def create_organisation(db: Session, name: str, plan: str = "free") -> Organisation:
    """Add a new organisation and flush it so it has an id."""
    org = Organisation(name=name.strip(), slug=unique_slug(db, name), plan=plan)
    db.add(org)
    db.flush()
    return org


def create_session(
    db: Session,
    user: User,
    ip: str | None = None,
    now: datetime | None = None,
) -> tuple[str, UserSession]:
    """Create one session and return ``(raw token, row)``. The token is shown once."""
    now = now or utcnow()
    token = generate_token()
    row = UserSession(
        org_id=user.org_id,
        user_id=user.id,
        token_hash=hash_token(token),
        created_at=now,
        last_seen_at=now,
        idle_expires_at=now + timedelta(hours=config.SESSION_IDLE_HOURS),
        expires_at=now + timedelta(hours=config.SESSION_MAX_HOURS),
        ip=ip,
    )
    db.add(row)
    db.flush()
    return token, row


def revoke_session(db: Session, session: UserSession) -> None:
    if session.revoked_at is None:
        session.revoked_at = utcnow()


def revoke_user_sessions(db: Session, user_id: int) -> None:
    """End every open session of one user (deactivate, password set)."""
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )


def _session_state_error(db: Session, row: UserSession, now: datetime) -> str | None:
    """Why a session cannot be used any more, or None when it is valid."""
    if row.revoked_at is not None:
        return "This session was signed out. Sign in again."
    if as_utc(row.expires_at) <= now:
        return "This session has expired. Sign in again."
    if as_utc(row.idle_expires_at) <= now:
        return "This session expired after a period without activity. Sign in again."
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        return "This account is not active."
    org = db.get(Organisation, row.org_id)
    if org is None or not org.is_active or org.id != user.org_id:
        return "This organisation is not active."
    return None


def get_auth_context(
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthContext:
    """FastAPI dependency: the signed-in user of this request.

    Updates the idle expiry on every accepted request (sliding window), but
    never beyond the fixed maximum session age.
    """
    if not authorization or not authorization.strip():
        raise _unauthorized("Not signed in. Send 'Authorization: Bearer <token>'.")
    scheme, _, token = authorization.strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise _unauthorized("Not signed in. Send 'Authorization: Bearer <token>'.")
    token = token.strip()

    row = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if row is None:
        raise _unauthorized("This session is not valid. Sign in again.")

    now = utcnow()
    problem = _session_state_error(db, row, now)
    if problem is not None:
        raise _unauthorized(problem)

    user = db.get(User, row.user_id)
    org = db.get(Organisation, row.org_id)
    assert user is not None and org is not None  # checked above

    # Sliding idle expiry, capped by the fixed session end.
    row.last_seen_at = now
    row.idle_expires_at = min(
        now + timedelta(hours=config.SESSION_IDLE_HOURS), as_utc(row.expires_at)
    )
    db.commit()
    return AuthContext(user=user, org=org, session=row, token=token)


def require_role(minimum: str, action: str):
    """Dependency factory: the caller must have at least this role."""

    def dependency(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not role_at_least(auth.user.role, minimum):
            allowed = [role for role in ROLES if role_at_least(role, minimum)]
            allowed_text = ", ".join(allowed[:-1]) + " or " + allowed[-1]
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Your role '{auth.user.role}' is not allowed to {action}. "
                    f"This needs a role of {allowed_text}."
                ),
            )
        return auth

    return dependency


# ---------------------------------------------------------------------------
# Login lockout
# ---------------------------------------------------------------------------
def lockout_seconds_left(db: Session, email: str, ip: str, now: datetime | None = None) -> int:
    """Seconds until the email or IP may try again. 0 means not locked.

    A success clears earlier failures. ``LOGIN_MAX_FAILURES`` failures inside
    the attempt window lock the email and the IP for ``LOGIN_LOCKOUT_MINUTES``
    from the latest failed attempt.
    """
    now = now or utcnow()
    window = timedelta(minutes=config.LOGIN_ATTEMPT_WINDOW_MINUTES)
    seconds = 0
    for column, value in ((LoginAttempt.email, email), (LoginAttempt.ip, ip)):
        last_success = db.scalar(
            select(func.max(LoginAttempt.created_at)).where(
                column == value, LoginAttempt.success.is_(True)
            )
        )
        since = now - window
        if last_success is not None:
            success_at = as_utc(last_success)
            assert success_at is not None
            if success_at > since:
                since = success_at
        failures = list(
            db.scalars(
                select(LoginAttempt.created_at)
                .where(
                    column == value,
                    LoginAttempt.success.is_(False),
                    LoginAttempt.created_at >= since,
                )
                .order_by(LoginAttempt.created_at.desc(), LoginAttempt.id.desc())
            )
        )
        if len(failures) >= config.LOGIN_MAX_FAILURES:
            latest = as_utc(failures[0])
            assert latest is not None
            until = latest + timedelta(minutes=config.LOGIN_LOCKOUT_MINUTES)
            remaining = int((until - now).total_seconds())
            if remaining > 0:
                seconds = max(seconds, remaining)
    return seconds


def record_login_attempt(db: Session, email: str, ip: str, success: bool) -> None:
    db.add(LoginAttempt(email=email, ip=ip, success=success, created_at=utcnow()))
    db.commit()


def locked_response(seconds: int) -> HTTPException:
    minutes = max(1, (seconds + 59) // 60)
    return HTTPException(
        status_code=429,
        detail=(
            "Too many failed sign-in attempts. "
            f"Try again in {minutes} minute{'s' if minutes != 1 else ''}."
        ),
        headers={"Retry-After": str(seconds)},
    )


# ---------------------------------------------------------------------------
# Invites
# ---------------------------------------------------------------------------
def create_invite(db: Session, user: User) -> tuple[str, UserInvite]:
    """Create a one-time set-password token for a user. Shown once."""
    now = utcnow()
    token = generate_token()
    invite = UserInvite(
        org_id=user.org_id,
        user_id=user.id,
        token_hash=hash_token(token),
        created_at=now,
        expires_at=now + timedelta(hours=config.INVITE_EXPIRE_HOURS),
    )
    db.add(invite)
    db.flush()
    return token, invite


# ---------------------------------------------------------------------------
# Ingest API key
# ---------------------------------------------------------------------------
def get_ingest_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> IngestApiKey:
    """FastAPI dependency for agent routes: the key row that owns the request.

    A missing key, an unknown key, a revoked key or a key of an inactive
    organisation gets 401. The caller updates ``last_used_at`` and commits.
    """
    if not x_api_key or not x_api_key.strip():
        raise _unauthorized(
            "An ingest API key is required. Send it in the X-API-Key header."
        )
    key = db.scalar(
        select(IngestApiKey).where(IngestApiKey.key_hash == hash_token(x_api_key.strip()))
    )
    if key is None or key.revoked_at is not None:
        raise _unauthorized("The ingest API key is not valid.")
    org = db.get(Organisation, key.org_id)
    if org is None or not org.is_active:
        raise _unauthorized("The organisation of this ingest API key is not active.")
    return key


def get_ingest_org(
    key: IngestApiKey = Depends(get_ingest_key), db: Session = Depends(get_db)
) -> Organisation:
    """FastAPI dependency for the ingest route: the org that owns the key."""
    org = db.get(Organisation, key.org_id)
    assert org is not None  # checked in get_ingest_key
    return org
