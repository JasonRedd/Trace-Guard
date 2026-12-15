"""ORM models for TRACEGUARD.

Account layer (Milestone 6):
  organisations     - one customer workspace
  users             - sign-in accounts (email, password hash, role)
  sessions          - revocable sign-in sessions (token kept as a hash)
  user_invites      - one-time set-password links created by an admin
  ingest_api_keys   - API keys that let an agent post events for one org
  login_attempts    - sign-in audit used for the lockout rule
  connectors        - per-org real-action connectors (webhook or command)

Security data (every table carries org_id, so each org sees only its data):
  assets              - hosts / endpoints seen in the environment
  activity_users      - people or accounts seen in the event log
  network_flows       - one row per observed network transfer
  security_events     - normalized event log (the source of truth)
  behaviour_baselines - learned normal activity per entity and metric
  footprint_edges     - learned relationships per entity (Footprint Intelligence)
  anomalies           - scored deviations with reason and evidence
  attack_paths        - linked chains of findings, rebuilt on each engine run
  attack_path_steps   - one ordered finding inside one attack path
  proposed_actions    - containment actions waiting for an analyst decision
  proposal_audit      - immutable log of every proposal state change
  action_executions   - one run of one approved action (simulated or connector)
  execution_audit     - immutable log of every execution attempt
"""

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Organisation(Base):
    __tablename__ = "organisations"
    id = None
