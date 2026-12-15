from __future__ import annotations

import threading
import time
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

PERMISSIONS = {
    "viewer": ["read"],
    "analyst": ["read", "decide", "execute", "run_engine"],
    "admin": ["read", "decide", "execute", "run_engine", "manage_users", "manage_ingest_keys", "manage_connectors"],
    "owner": ["read", "decide", "execute", "run_engine", "manage_users", "manage_ingest_keys", "manage_connectors", "manage_org"],
}


def permissions_for(role):
    return list(PERMISSIONS.get(role, []))


def role_at_least(role, minimum):
    return ROLE_ORDER.get(role, -1) >= ROLE_ORDER.get(minimum, len(ROLES))


def as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def client_ip(request):
    return request.client.host if request.client else "unknown"


_login_rate_lock = threading.Lock()
_login_rate_buckets = {}


def check_login_rate_limit(ip):
    now = time.time()
    window = 60.0
    with _login_rate_lock:
        bucket = _login_rate_buckets.setdefault(ip, [])
        bucket[:] = [t for t in bucket if now - t < window]
        if len(bucket) >= config.LOGIN_RATE_LIMIT_PER_MINUTE:
            raise HTTPException(
                status_code=429,
                detail="Too many login requests. Try again in a minute.",
                headers={"Retry-After": "60"},
            )
        bucket.append(now)


@dataclass
class AuthContext:
    user: User
    org: Organisation
    session: UserSession
    token: str


def _unauthorized(detail):
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def unique_slug(db, name):
    base = slugify(name)
    candidate = base
    suffix = 2
    while db.scalar(select(Organisation.id).where(Organisation.slug == candidate)):
        candidate = f"{base}-{suffix}"
        suffix += 1
    return candidate


def create_organisation(db, name, plan="free"):
    org = Organisation(name=name.strip(), slug=unique_slug(db, name), plan=plan)
    db.add(org)
    db.flush()
    return org


def create_session(db, user, ip=None, now=None):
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


def revoke_session(db, session):
    if session.revoked_at is None:
        session.revoked_at = utcnow()


def revoke_user_sessions(db, user_id):
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )


def _session_state_error(db, row, now):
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


def get_auth_context(request, authorization=None, db=Depends(get_db)):
    pass
