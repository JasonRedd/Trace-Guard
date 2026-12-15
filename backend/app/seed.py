from __future__ import annotations

import argparse
import random
import sys
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, inspect, select
from sqlalchemy.orm import Session

from . import config
from .config import IS_PRODUCTION
from .database import SessionLocal, engine
from .engine import run_engine
from .ingest import store_events
from .models import (
    ActionExecution,
    ActivityUser,
    Anomaly,
    Asset,
    AttackPath,
    AttackPathStep,
    BehaviourBaseline,
    ExecutionAudit,
    FootprintEdge,
    IngestApiKey,
    LoginAttempt,
    NetworkFlow,
    Organisation,
    ProposalAudit,
    ProposedAction,
    SecurityEvent,
    Session as UserSession,
    User,
    UserInvite,
)
from .schemas import AssetRef, EventIn, NetworkInfo, ProcessInfo
from .security import (
    generate_password,
    hash_password,
    normalize_email,
    password_problem,
)

USERS = [
    {"username": "alice", "display_name": "Alice Nair", "department": "Finance", "start_hour": 10, "hostname": "ws-01", "ip": "10.0.0.5", "processes": ["chrome.exe", "excel.exe", "outlook.exe", "teams.exe"], "external": ("198.51.100.20", 443)},
    {"username": "bob", "display_name": "Bob Menon", "department": "Engineering", "start_hour": 9, "hostname": "ws-02", "ip": "10.0.0.6", "processes": ["chrome.exe", "code.exe", "git.exe", "teams.exe"], "external": ("198.51.100.30", 443)},
    {"username": "carol", "display_name": "Carol Iqbal", "department": "HR", "start_hour": 11, "hostname": "ws-03", "ip": "10.0.0.7", "processes": ["chrome.exe", "outlook.exe", "word.exe", "teams.exe"], "external": ("198.51.100.40", 443)},
]

SERVER = {"hostname": "srv-01", "ip": "10.0.0.10", "os": "Ubuntu 24.04"}
DAYS = 7


def _event(event_type, when, *, user=None, hostname=None, ip=None, process=None, command_line=None, network=None, raw=None):
    from .schemas import AssetRef as A, EventIn as E, NetworkInfo as N, ProcessInfo as P
    return E(
        event_type=event_type,
        timestamp=when,
        user=user["username"] if user else None,
        asset=A(hostname=hostname, ip=ip) if hostname else None,
        process=P(name=process, command_line=command_line) if process else None,
        network=network,
        source="demo-agent",
        raw=raw or {"demo": True},
    )


def build_demo_events():
    rng = random.Random(42)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(days=DAYS - 1)
    events = []
    for day in range(DAYS):
        day_start = start + timedelta(days=day)
        for user in USERS:
            login_hour = user["start_hour"] + rng.randint(-1, 1)
            login_at = day_start.replace(hour=login_hour, minute=rng.randint(0, 25))
            events.append(_event("login", login_at, user=user, hostname=user["hostname"], ip=user["ip"], raw={"demo": True, "kind": "routine_login"}))
            for offset in range(8):
                hour_at = (day_start + timedelta(hours=login_hour + offset)).replace(minute=rng.randint(0, 59), second=rng.randint(0, 59))
                events.append(_event("process_start", hour_at, user=user, hostname=user["hostname"], ip=user["ip"], process=rng.choice(user["processes"]), command_line=rng.choice(user["processes"]), raw={"demo": True, "kind": "routine_process"}))
                events.append(_event("network_flow", hour_at, user=user, hostname=user["hostname"], ip=user["ip"], network=NetworkInfo(src_ip=user["ip"], dst_ip=SERVER["ip"], dst_port=443, protocol="TCP", bytes_out=rng.randint(300000, 2500000), bytes_in=rng.randint(200000, 3000000)), raw={"demo": True, "kind": "normal_server_flow"}))
                dst_ip, dst_port = user["external"]
                events.append(_event("network_flow", hour_at, user=user, hostname=user["hostname"], ip=user["ip"], network=NetworkInfo(src_ip=user["ip"], dst_ip=dst_ip, dst_port=dst_port, protocol="TCP", bytes_out=rng.randint(40000, 400000), bytes_in=rng.randint(100000, 900000)), raw={"demo": True, "kind": "normal_internet_flow"}))
            events.append(_event("logout", day_start.replace(hour=min(login_hour + 8, 23), minute=rng.randint(0, 59)), user=user, hostname=user["hostname"], ip=user["ip"], raw={"demo": True, "kind": "routine_logout"}))
    anomaly_day = start + timedelta(days=DAYS - 1)
    alice, bob, carol = USERS[0], USERS[1], USERS[2]
    events.append(_event("login", anomaly_day.replace(hour=3, minute=12, second=0), user=alice, hostname=alice["hostname"], ip=alice["ip"], raw={"demo": True, "kind": "injected_off_hours_login"}))
    events.append(_event("process_start", anomaly_day.replace(hour=14, minute=5, second=0), user=bob, hostname=bob["hostname"], ip=bob["ip"], process="mimikatz.exe", command_line="mimikatz.exe sekurlsa::logonpasswords", raw={"demo": True, "kind": "injected_rare_process"}))
    events.append(_event("network_flow", anomaly_day.replace(hour=15, minute=40, second=0), user=carol, hostname=carol["hostname"], ip=carol["ip"], network=NetworkInfo(src_ip=carol["ip"], dst_ip=carol["external"][0], dst_port=carol["external"][1], protocol="TCP", bytes_out=850 * 1024 * 1024, bytes_in=2 * 1024 * 1024), raw={"demo": True, "kind": "injected_large_transfer"}))
    events.append(_event("network_flow", anomaly_day.replace(hour=16, minute=20, second=0), user=bob, hostname=bob["hostname"], ip=bob["ip"], network=NetworkInfo(src_ip=bob["ip"], dst_ip="203.0.113.77", dst_port=8443, protocol="TCP", bytes_out=620 * 1024 * 1024, bytes_in=3 * 1024 * 1024), raw={"demo": True, "kind": "injected_new_destination"}))
    events.append(_event("network_flow", anomaly_day.replace(hour=3, minute=20, second=0), user=alice, hostname=alice["hostname"], ip=alice["ip"], network=NetworkInfo(src_ip=alice["ip"], dst_ip=alice["external"][0], dst_port=alice["external"][1], protocol="TCP", bytes_out=450 * 1024 * 1024, bytes_in=1 * 1024 * 1024), raw={"demo": True, "kind": "injected_large_transfer"}))
    return events


def reset_database(db):
    for model in (
        ActionExecution, ExecutionAudit, ProposalAudit, ProposedAction,
        AttackPathStep, AttackPath, Anomaly, BehaviourBaseline, FootprintEdge,
        NetworkFlow, SecurityEvent, Asset, ActivityUser, UserInvite,
        UserSession, IngestApiKey, LoginAttempt, User, Organisation,
    ):
        db.execute(delete(model))
    db.commit()


def seed_data(db, org_id):
    events = build_demo_events()
    store_events(db, events, org_id)
    for user in USERS:
        row = db.scalar(select(ActivityUser).where(ActivityUser.org_id == org_id, ActivityUser.username == user["username"]))
        if row:
            row.display_name = user["display_name"]
            row.department = user["department"]
            row.role = "employee"
        asset = db.scalar(select(Asset).where(Asset.org_id == org_id, Asset.hostname == user["hostname"]))
        if asset:
            asset.department = user["department"]
            asset.os = "Windows 11"
    server = db.scalar(select(Asset).where(Asset.org_id == org_id, Asset.hostname == SERVER["hostname"]))
    if server is None:
        db.add(Asset(org_id=org_id, hostname=SERVER["hostname"], ip_address=SERVER["ip"], os=SERVER["os"], department="IT", criticality=5))
    db.commit()
    result = run_engine(db, org_id)
    result["events"] = len(events)
    return result


def seed(db, reset=False, owner_email=None, owner_password=None):
    if reset:
        reset_database(db)
    org = db.scalar(select(Organisation).where(Organisation.slug == config.DEMO_ORG_SLUG))
    if org is None:
        org = Organisation(name=config.DEMO_ORG_NAME, slug=config.DEMO_ORG_SLUG, plan="free")
        db.add(org)
        db.flush()
    email = normalize_email(owner_email or config.DEMO_OWNER_EMAIL)
    owner = db.scalar(select(User).where(User.org_id == org.id, User.email == email))
    generated_password = None
    if owner is None:
        chosen = owner_password or config.DEMO_OWNER_PASSWORD or generate_password()
        problem = password_problem(chosen)
        if problem is not None:
            raise ValueError(f"The demo owner password is not allowed: {problem}")
        owner = User(
            org_id=org.id,
            email=email,
            password_hash=hash_password(chosen),
            full_name="Demo Owner",
            role="owner",
            is_active=True,
        )
        db.add(owner)
        db.commit()
        if not owner_password and not config.DEMO_OWNER_PASSWORD:
            generated_password = chosen
    result = seed_data(db, org.id)
    result["org_name"] = org.name
    result["org_slug"] = org.slug
    result["owner_email"] = email
    result["owner_password"] = generated_password
    return result


def _has_data(db):
    return bool(db.scalar(select(func.count()).select_from(SecurityEvent)))


def main():
    parser = argparse.ArgumentParser(description="Seed the TRACEGUARD demo organisation.")
    parser.add_argument("--reset", action="store_true", help="delete existing data first")
    parser.add_argument("--if-empty", action="store_true", help="seed only when no security events exist")
    parser.add_argument("--demo", action="store_true", help="create the demo organisation and demo data (dev only; required in production)")
    parser.add_argument("--email", default=None, help="login email for the demo owner")
    parser.add_argument("--password", default=None, help="password for a new demo owner (default: generate one)")
    args = parser.parse_args()

    if IS_PRODUCTION and not args.demo:
        print(
            "Refusing to seed demo data in production without --demo. "
            "Create the first owner with: python -m app.create_owner",
            file=sys.stderr,
        )
        sys.exit(1)

    tables = set(inspect(engine).get_table_names())
    if "organisations" not in tables:
        print("Database is not migrated. Run: alembic upgrade head", file=sys.stderr)
        sys.exit(1)

    with SessionLocal() as db:
        if args.if_empty and _has_data(db):
            print("Seed skipped: database already has events.")
            return
        try:
            result = seed(
                db,
                reset=args.reset,
                owner_email=args.email,
                owner_password=args.password,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
        print(
            "Seed complete: "
            f"{result['events']} events, {result['baselines_updated']} baselines, "
            f"{result['anomalies_found']} anomalies, "
            f"{result['footprint_edges']} footprint edges "
            f"({result['footprint_findings']} new-edge findings), "
            f"{result['attack_paths']} attack paths, "
            f"{result['proposals_created']} new proposals."
        )
        print(f"Organisation: {result['org_name']} (slug: {result['org_slug']})")
        print(f"Owner login:  {result['owner_email']}")
        if result["owner_password"]:
            print(f"Owner password (shown once): {result['owner_password']}")
        else:
            print("Owner password: unchanged (the owner already existed).")


if __name__ == "__main__":
    main()
