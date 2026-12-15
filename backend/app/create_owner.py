"""Create the first organisation and owner on a fresh production database.

Usage:

    python -m app.create_owner

The command prompts for an organisation name, an owner email and a password.
It refuses to run if any owner already exists, so it is safe to call on a
fresh database only. It never prints the password back.
"""

from __future__ import annotations

import getpass
import sys

from sqlalchemy import func, select

from . import config
from .auth import create_organisation, create_session
from .database import SessionLocal, engine
from .models import Organisation, User, utcnow
from .security import hash_password, is_valid_email, normalize_email, password_problem


def main() -> None:
    # Make sure the schema exists.
    tables = set(__import__("sqlalchemy").inspect(engine).get_table_names())
    if "organisations" not in tables:
        print("Database is not migrated. Run: alembic upgrade head", file=sys.stderr)
        sys.exit(1)

    with SessionLocal() as db:
        existing_owners = db.scalar(select(func.count()).select_from(User).where(User.role == "owner"))
        if existing_owners and existing_owners > 0:
            print(
                "An owner already exists. Use the normal invite flow instead.",
                file=sys.stderr,
            )
            sys.exit(1)

        org_name = input("Organisation name: ").strip()
        if not org_name:
            print("Organisation name is required.", file=sys.stderr)
            sys.exit(1)

        email_raw = input("Owner email: ").strip()
        email = normalize_email(email_raw)
        if not is_valid_email(email):
            print("Enter a valid email address.", file=sys.stderr)
            sys.exit(1)

        while True:
            password = getpass.getpass("Owner password: ")
            problem = password_problem(password)
            if problem is not None:
                print(problem, file=sys.stderr)
                continue
            confirm = getpass.getpass("Confirm password: ")
            if confirm != password:
                print("The two passwords do not match.", file=sys.stderr)
                continue
            break

        org = create_organisation(db, org_name)
        user = User(
            org_id=org.id,
            email=email,
            password_hash=hash_password(password),
            full_name="Owner",
            role="owner",
            is_active=True,
            last_login_at=utcnow(),
        )
        db.add(user)
        db.flush()
        token, row = create_session(db, user, ip=None)
        db.commit()

        print(f"Created organisation: {org.name} (slug: {org.slug})")
        print(f"Owner: {user.email}")
        print("Sign in with the password you entered. No password is stored in plain text.")
        # Token printed once for convenience; it is a session, not the password.
        print(f"Session token (optional, shown once): {token}")


if __name__ == "__main__":
    main()
