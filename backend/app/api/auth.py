"""Auth API: register, login, logout, me, refresh and invite acceptance."""

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import (
    AuthContext,
    as_utc,
    check_login_rate_limit,
    client_ip,
    create_organisation,
    create_session,
    get_auth_context,
    lockout_seconds_left,
    locked_response,
    permissions_for,
    record_login_attempt,
    revoke_session,
    revoke_user_sessions,
)
from ..database import get_db
from ..models import Organisation, User, UserInvite, utcnow
from ..schemas import (
    AuthOut,
    InviteAcceptIn,
    LoginIn,
    MeOut,
    OrgOut,
    RefreshOut,
    RegisterIn,
    UserOut,
)
from ..security import (
    hash_password,
    hash_token,
    is_valid_email,
    normalize_email,
    password_problem,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _auth_out(token: str, row, user: User, org: Organisation) -> AuthOut:
    return AuthOut(
        token=token,
        expires_at=row.expires_at,
        idle_expires_at=row.idle_expires_at,
        user=UserOut.model_validate(user),
        organisation=OrgOut.model_validate(org),
    )


@router.post("/register", response_model=AuthOut, status_code=201)
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)) -> AuthOut:
    email = normalize_email(payload.email)
    if not is_valid_email(email):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    problem = password_problem(payload.password)
    if problem is not None:
        raise HTTPException(status_code=400, detail=problem)

    org = create_organisation(db, payload.org_name)
    user = User(
        org_id=org.id,
        email=email,
        password_hash=hash_password(payload.password),
        full_name=(payload.full_name or "").strip(),
        role="owner",
        is_active=True,
        last_login_at=utcnow(),
    )
    db.add(user)
    db.flush()
    token, row = create_session(db, user, client_ip(request))
    db.commit()
    db.refresh(user)
    db.refresh(org)
    db.refresh(row)
    return _auth_out(token, row, user, org)


@router.post("/login", response_model=AuthOut)
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)) -> AuthOut:
    email = normalize_email(payload.email)
    ip = client_ip(request)
    check_login_rate_limit(ip)
    now = utcnow()

    seconds = lockout_seconds_left(db, email, ip, now)
    if seconds > 0:
        raise locked_response(seconds)

    query = (
        select(User, Organisation)
        .join(Organisation, Organisation.id == User.org_id)
        .where(User.email == email)
    )
    if payload.org:
        query = query.where(Organisation.slug == payload.org.strip().lower())
    candidates = list(db.execute(query))

    matched = [
        (user, org)
        for user, org in candidates
        if user.is_active and verify_password(payload.password, user.password_hash)
    ]
    if not matched:
        record_login_attempt(db, email, ip, success=False)
        raise HTTPException(status_code=401, detail="Email or password is wrong.")
    if len(matched) > 1:
        raise HTTPException(
            status_code=400,
            detail=(
                "This email is used in more than one organisation. Add your "
                "organisation code (the 'org' field) to sign in."
            ),
        )

    user, org = matched[0]
    if not org.is_active:
        raise HTTPException(status_code=403, detail="This organisation is not active.")

    record_login_attempt(db, email, ip, success=True)
    user.last_login_at = utcnow()
    token, row = create_session(db, user, ip)
    db.commit()
    db.refresh(user)
    db.refresh(org)
    db.refresh(row)
    return _auth_out(token, row, user, org)


@router.post("/logout")
def logout(
    auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> dict:
    revoke_session(db, auth.session)
    db.commit()
    return {"detail": "Signed out."}


@router.get("/me", response_model=MeOut)
def me(auth: AuthContext = Depends(get_auth_context)) -> MeOut:
    return MeOut(
        user=UserOut.model_validate(auth.user),
        organisation=OrgOut.model_validate(auth.org),
        permissions=permissions_for(auth.user.role),
    )


@router.post("/refresh", response_model=RefreshOut)
def refresh(
    auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> RefreshOut:
    revoke_session(db, auth.session)
    token, row = create_session(
        db, auth.user, auth.session.ip, now=utcnow()
    )
    db.commit()
    db.refresh(row)
    return RefreshOut(
        token=token, expires_at=row.expires_at, idle_expires_at=row.idle_expires_at
    )


@router.post("/accept-invite", response_model=AuthOut)
def accept_invite(
    payload: InviteAcceptIn, request: Request, db: Session = Depends(get_db)
) -> AuthOut:
    invite = db.scalar(
        select(UserInvite).where(UserInvite.token_hash == hash_token(payload.token.strip()))
    )
    now = utcnow()
    if (
        invite is None
        or invite.used_at is not None
        or as_utc(invite.expires_at) <= now
    ):
        raise HTTPException(
            status_code=400,
            detail="This set-password link is not valid or has expired. Ask an admin for a new one.",
        )
    user = db.get(User, invite.user_id)
    org = db.get(Organisation, invite.org_id)
    if user is None or org is None or not org.is_active:
        raise HTTPException(
            status_code=400,
            detail="This set-password link is not valid or has expired. Ask an admin for a new one.",
        )
    problem = password_problem(payload.password)
    if problem is not None:
        raise HTTPException(status_code=400, detail=problem)

    user.password_hash = hash_password(payload.password)
    user.is_active = True
    user.last_login_at = now
    invite.used_at = now
    for other in db.scalars(
        select(UserInvite).where(UserInvite.user_id == user.id, UserInvite.used_at.is_(None))
    ):
        other.used_at = now
    revoke_user_sessions(db, user.id)
    token, row = create_session(db, user, client_ip(request), now=now)
    db.commit()
    db.refresh(user)
    db.refresh(org)
    db.refresh(row)
    return _auth_out(token, row, user, org)
