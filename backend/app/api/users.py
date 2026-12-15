"""User management API (admin and owner).

GET   /api/users                    list users in the caller's organisation
POST  /api/users                    create a user and return a one-time invite
PATCH /api/users/{id}               change role, name or active flag
POST  /api/users/{id}/deactivate    deactivate a user and revoke their sessions

There is no email service. The invite is a one-time set-password link (and
token) that the admin copies and shares. It works once and expires after
``INVITE_EXPIRE_HOURS``. See ``POST /api/auth/accept-invite``.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import (
    ROLES,
    AuthContext,
    create_invite,
    require_role,
    revoke_user_sessions,
)
from ..database import get_db
from ..models import User, UserInvite, utcnow
from ..schemas import UserCreateIn, UserCreatedOut, UserOut, UserUpdateIn
from ..security import is_valid_email, normalize_email

router = APIRouter(prefix="/api/users", tags=["users"])

_admin = require_role("admin", "manage users")


def _find_user(db: Session, auth: AuthContext, user_id: int) -> User:
    """A user of the caller's organisation. Another org's id is a 404."""
    user = db.scalar(
        select(User).where(User.id == user_id, User.org_id == auth.org.id)
    )
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


def _active_owner_count(db: Session, org_id: int) -> int:
    return len(
        list(
            db.scalars(
                select(User.id).where(
                    User.org_id == org_id, User.role == "owner", User.is_active.is_(True)
                )
            )
        )
    )


def _check_manage(actor: User, target: User | None = None, new_role: str | None = None) -> None:
    if target is not None and target.role == "owner" and actor.role != "owner":
        raise HTTPException(
            status_code=403, detail="Only an owner can change an owner account."
        )
    if new_role == "owner" and actor.role != "owner":
        raise HTTPException(
            status_code=403, detail="Only an owner can give the owner role."
        )


@router.get("", response_model=list[UserOut])
def list_users(
    auth: AuthContext = Depends(_admin), db: Session = Depends(get_db)
) -> list[User]:
    """Every user of the caller's organisation, by email."""
    return list(
        db.scalars(
            select(User).where(User.org_id == auth.org.id).order_by(User.email, User.id)
        )
    )


@router.post("", response_model=UserCreatedOut, status_code=201)
def create_user(
    payload: UserCreateIn,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> UserCreatedOut:
    """Create an inactive user and return a one-time set-password link."""
    email = normalize_email(payload.email)
    if not is_valid_email(email):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    role = (payload.role or "viewer").strip().lower()
    if role not in ROLES:
        raise HTTPException(
            status_code=400, detail=f"Role must be one of: {', '.join(ROLES)}."
        )
    _check_manage(auth.user, new_role=role)

    existing = db.scalar(
        select(User).where(User.org_id == auth.org.id, User.email == email)
    )
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="A user with this email already exists in this organisation.",
        )

    user = User(
        org_id=auth.org.id,
        email=email,
        full_name=(payload.full_name or "").strip(),
        password_hash=None,
        role=role,
        is_active=False,
    )
    db.add(user)
    db.flush()
    token, invite = create_invite(db, user)
    db.commit()
    db.refresh(user)
    db.refresh(invite)
    return UserCreatedOut(
        user=UserOut.model_validate(user),
        invite_token=token,
        invite_path=f"/accept-invite?token={token}",
        invite_expires_at=invite.expires_at,
    )


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdateIn,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> User:
    """Change the role, name or active flag of a user in the same org."""
    target = _find_user(db, auth, user_id)
    new_role = payload.role.strip().lower() if payload.role is not None else None
    if new_role is not None and new_role not in ROLES:
        raise HTTPException(
            status_code=400, detail=f"Role must be one of: {', '.join(ROLES)}."
        )
    _check_manage(auth.user, target, new_role)

    if target.id == auth.user.id:
        if new_role is not None and new_role != target.role:
            raise HTTPException(
                status_code=400, detail="You cannot change your own role."
            )
        if payload.is_active is False:
            raise HTTPException(
                status_code=400, detail="You cannot deactivate your own account."
            )

    losing_owner = (
        target.role == "owner"
        and target.is_active
        and (
            (new_role is not None and new_role != "owner")
            or payload.is_active is False
        )
    )
    if losing_owner and _active_owner_count(db, auth.org.id) <= 1:
        raise HTTPException(
            status_code=400,
            detail="An organisation must keep at least one active owner.",
        )

    if new_role is not None:
        target.role = new_role
    if payload.full_name is not None:
        target.full_name = payload.full_name.strip()
    if payload.is_active is not None:
        target.is_active = payload.is_active
        if not payload.is_active:
            revoke_user_sessions(db, target.id)
    db.commit()
    db.refresh(target)
    return target


@router.post("/{user_id}/resend-invite", response_model=UserCreatedOut)
def resend_invite(
    user_id: int,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> UserCreatedOut:
    """Issue a new one-time set-password code for a pending (inactive) user."""
    target = _find_user(db, auth, user_id)
    if target.is_active:
        raise HTTPException(
            status_code=400,
            detail="This user already has a password. No new invite is needed.",
        )
    _check_manage(auth.user, target)
    from ..models import UserInvite
    for other in db.scalars(
        select(UserInvite).where(
            UserInvite.user_id == target.id, UserInvite.used_at.is_(None)
        )
    ):
        other.used_at = utcnow()
    token, invite = create_invite(db, target)
    db.commit()
    db.refresh(invite)
    return UserCreatedOut(
        user=UserOut.model_validate(target),
        invite_token=token,
        invite_path=f"/accept-invite?token={token}",
        invite_expires_at=invite.expires_at,
    )


@router.post("/{user_id}/deactivate", response_model=UserOut)
def deactivate_user(
    user_id: int,
    auth: AuthContext = Depends(_admin),
    db: Session = Depends(get_db),
) -> User:
    """Deactivate a user and revoke every open session of that user."""
    target = _find_user(db, auth, user_id)
    _check_manage(auth.user, target)
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=400, detail="You cannot deactivate your own account."
        )
    if target.role == "owner" and target.is_active and _active_owner_count(db, auth.org.id) <= 1:
        raise HTTPException(
            status_code=400,
            detail="An organisation must keep at least one active owner.",
        )
    target.is_active = False
    revoke_user_sessions(db, target.id)
    db.commit()
    db.refresh(target)
    return target
