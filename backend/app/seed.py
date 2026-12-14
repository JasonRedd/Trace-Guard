"""Demo data generator for TRACEGUARD.

Creates seven days of normal activity for three users, then injects three
attack-like behaviours on the last day:

  * alice logs in at 03:12 UTC (outside her normal 10:00 start)
  * bob runs mimikatz.exe (a rare process)
  * carol sends 850 MB to her usual external host (abnormal transfer)
  * alice sends 450 MB to an external host she normally uses lightly
  * bob sends 620 MB to a brand-new external destination (footprint finding)

Usage::

    python -m app.seed            # add demo data and run the engine
    python -m app.seed --reset    # delete everything first
    python -m app.seed --if-empty # only seed when the event table is empty
"""

from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .database import Base, SessionLocal, engine
from .engine import run_engine
from .ingest import store_events
from .models import (
    ActionExecution,
    Anomaly,
    Asset,
    AttackPath,
    AttackPathStep,
    BehaviourBaseline,
    ExecutionAudit,
    FootprintEdge,
    NetworkFlow,
    ProposalAudit,
    ProposedAction,
    SecurityEvent,
    User,
)
from .schemas import AssetRef, EventIn, NetworkInfo, ProcessInfo

# Demo users, their normal work start hour and their workstation.
USERS = [
    {
        "username": "alice",
        "display_name": "Alice Nair",
        "department": "Finance",
        "start_hour": 10,
        "hostname": "ws-01",
        "ip": "10.0.0.5",
        "processes": ["chrome.exe", "excel.exe", "outlook.exe", "teams.exe"],
        "external": ("198.51.100.20", 443),
    },
    {
        "username": "bob",
        "display_name": "Bob Menon",
        "department": "Engineering",
        "start_hour": 9,
        "hostname": "ws-02",
        "ip": "10.0.0.6",
        "processes": ["chrome.exe", "code.exe", "git.exe", "teams.exe"],
        "external": ("198.51.100.30", 443),
    },
    {
        "username": "carol",
        "display_name": "Carol Iqbal",
        "department": "HR",
        "start_hour": 11,
        "hostname": "ws-03",
        "ip": "10.0.0.7",
        "processes": ["chrome.exe", "outlook.exe", "word.exe", "teams.exe"],
        "external": ("198.51.100.40", 443),
    },
]

SERVER = {"hostname": "srv-01", "ip": "10.0.0.10", "os": "Ubuntu 24.04"}
DAYS = 7


def _event(
    event_type: str,
    when: datetime,
    *,
    user: dict | None = None,
    hostname: str | None = None,
    ip: str | None = None,
    process: str | None = None,
    command_line: str | None = None,
    network: NetworkInfo | None = None,
    raw: dict | None = None,
) -> EventIn:
    """Helper that fills the common event fields."""
    return EventIn(
        event_type=event_type,
        timestamp=when,
        user=user["username"] if user else None,
        asset=AssetRef(hostname=hostname, ip=ip) if hostname else None,
        process=ProcessInfo(name=process, command_line=command_line) if process else None,
        network=network,
        source="demo-agent",
        raw=raw or {"demo": True},
    )


def _normal_traffic(rng: random.Random, when: datetime, user: dict) -> list[EventIn]:
    """Typical server and internet traffic for one user-hour."""
    events: list[EventIn] = []
    events.append(
        _event(
            "network_flow",
            when,
            user=user,
            hostname=user["hostname"],
            ip=user["ip"],
            network=NetworkInfo(
                src_ip=user["ip"],
                dst_ip=SERVER["ip"],
                dst_port=443,
                protocol="TCP",
                bytes_out=rng.randint(300_000, 2_500_000),
                bytes_in=rng.randint(200_000, 3_000_000),
            ),
            raw={"demo": True, "kind": "normal_server_flow"},
        )
    )
    dst_ip, dst_port = user["external"]
    events.append(
        _event(
            "network_flow",
            when,
            user=user,
            hostname=user["hostname"],
            ip=user["ip"],
            network=NetworkInfo(
                src_ip=user["ip"],
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol="TCP",
                bytes_out=rng.randint(40_000, 400_000),
                bytes_in=rng.randint(100_000, 900_000),
            ),
            raw={"demo": True, "kind": "normal_internet_flow"},
        )
    )
    return events


def build_demo_events() -> list[EventIn]:
    """Return the full demo event list (normal history + injected anomalies)."""
    rng = random.Random(42)  # fixed seed = repeatable demo
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(days=DAYS - 1)
    events: list[EventIn] = []

    for day in range(DAYS):
        day_start = start + timedelta(days=day)
        for user in USERS:
            login_hour = user["start_hour"] + rng.randint(-1, 1)
            login_at = day_start.replace(hour=login_hour, minute=rng.randint(0, 25))
            events.append(
                _event(
                    "login",
                    login_at,
                    user=user,
                    hostname=user["hostname"],
                    ip=user["ip"],
                    raw={"demo": True, "kind": "routine_login"},
                )
            )
            # Eight active hours, three events per hour on average.
            for offset in range(8):
                hour_at = (day_start + timedelta(hours=login_hour + offset)).replace(
                    minute=rng.randint(0, 59), second=rng.randint(0, 59)
                )
                events.append(
                    _event(
                        "process_start",
                        hour_at,
                        user=user,
                        hostname=user["hostname"],
                        ip=user["ip"],
                        process=rng.choice(user["processes"]),
                        command_line=rng.choice(user["processes"]),
                        raw={"demo": True, "kind": "routine_process"},
                    )
                )
                events.extend(_normal_traffic(rng, hour_at, user))
            events.append(
                _event(
                    "logout",
                    day_start.replace(hour=min(login_hour + 8, 23), minute=rng.randint(0, 59)),
                    user=user,
                    hostname=user["hostname"],
                    ip=user["ip"],
                    raw={"demo": True, "kind": "routine_logout"},
                )
            )

    # --- Injected anomalies on the last day --------------------------------
    anomaly_day = start + timedelta(days=DAYS - 1)
    alice = USERS[0]
    bob = USERS[1]
    carol = USERS[2]

    events.append(
        _event(
            "login",
            anomaly_day.replace(hour=3, minute=12, second=0),
            user=alice,
            hostname=alice["hostname"],
            ip=alice["ip"],
            raw={"demo": True, "kind": "injected_off_hours_login"},
        )
    )
    events.append(
        _event(
            "process_start",
            anomaly_day.replace(hour=14, minute=5, second=0),
            user=bob,
            hostname=bob["hostname"],
            ip=bob["ip"],
            process="mimikatz.exe",
            command_line="mimikatz.exe sekurlsa::logonpasswords",
            raw={"demo": True, "kind": "injected_rare_process"},
        )
    )
    events.append(
        _event(
            "network_flow",
            anomaly_day.replace(hour=15, minute=40, second=0),
            user=carol,
            hostname=carol["hostname"],
            ip=carol["ip"],
            network=NetworkInfo(
                src_ip=carol["ip"],
                dst_ip=carol["external"][0],
                dst_port=carol["external"][1],
                protocol="TCP",
                bytes_out=850 * 1024 * 1024,
                bytes_in=2 * 1024 * 1024,
            ),
            raw={"demo": True, "kind": "injected_large_transfer"},
        )
    )
    # Milestone 3: a new destination that bob never used before, with a large
    # upload. Footprint Intelligence raises this edge as a critical finding.
    events.append(
        _event(
            "network_flow",
            anomaly_day.replace(hour=16, minute=20, second=0),
            user=bob,
            hostname=bob["hostname"],
            ip=bob["ip"],
            network=NetworkInfo(
                src_ip=bob["ip"],
                dst_ip="203.0.113.77",
                dst_port=8443,
                protocol="TCP",
                bytes_out=620 * 1024 * 1024,
                bytes_in=3 * 1024 * 1024,
            ),
            raw={"demo": True, "kind": "injected_new_destination"},
        )
    )
    events.append(
        _event(
            "network_flow",
            anomaly_day.replace(hour=3, minute=20, second=0),
            user=alice,
            hostname=alice["hostname"],
            ip=alice["ip"],
            network=NetworkInfo(
                src_ip=alice["ip"],
                dst_ip=alice["external"][0],
                dst_port=alice["external"][1],
                protocol="TCP",
                bytes_out=450 * 1024 * 1024,
                bytes_in=1 * 1024 * 1024,
            ),
            raw={"demo": True, "kind": "injected_large_transfer"},
        )
    )
    return events


def reset_database(db: Session) -> None:
    """Delete all rows, in foreign-key-safe order."""
    for model in (
        ExecutionAudit,
        ActionExecution,
        ProposalAudit,
        ProposedAction,
        AttackPathStep,
        AttackPath,
        Anomaly,
        BehaviourBaseline,
        FootprintEdge,
        NetworkFlow,
        SecurityEvent,
        Asset,
        User,
    ):
        db.execute(delete(model))
    db.commit()


def seed(db: Session, reset: bool = False) -> dict:
    """Load demo data and run the behaviour engine."""
    if reset:
        reset_database(db)
    events = build_demo_events()
    store_events(db, events)

    # Add descriptive metadata to assets and users (ingest only knows names).
    for user in USERS:
        row = db.scalar(select(User).where(User.username == user["username"]))
        if row:
            row.display_name = user["display_name"]
            row.department = user["department"]
            row.role = "employee"
        asset = db.scalar(select(Asset).where(Asset.hostname == user["hostname"]))
        if asset:
            asset.department = user["department"]
            asset.os = "Windows 11"
    server = db.scalar(select(Asset).where(Asset.hostname == SERVER["hostname"]))
    if server is None:
        db.add(
            Asset(
                hostname=SERVER["hostname"],
                ip_address=SERVER["ip"],
                os=SERVER["os"],
                department="IT",
                criticality=5,
            )
        )
    db.commit()

    result = run_engine(db)
    result["events"] = len(events)
    return result


def _has_data(db: Session) -> bool:
    return bool(db.scalar(select(func.count()).select_from(SecurityEvent)))


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed TRACEGUARD demo data.")
    parser.add_argument("--reset", action="store_true", help="delete existing data first")
    parser.add_argument(
        "--if-empty",
        action="store_true",
        help="seed only when no security events exist (used by Docker startup)",
    )
    args = parser.parse_args()

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        if args.if_empty and _has_data(db):
            print("Seed skipped: database already has events.")
            return
        result = seed(db, reset=args.reset)
        print(
            "Seed complete: "
            f"{result['events']} events, {result['baselines_updated']} baselines, "
            f"{result['anomalies_found']} anomalies, "
            f"{result['footprint_edges']} footprint edges "
            f"({result['footprint_findings']} new-edge findings), "
            f"{result['attack_paths']} attack paths."
        )


if __name__ == "__main__":
    main()
