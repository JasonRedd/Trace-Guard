"""agent heartbeat and ingest counters

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-15 08:30:00.000000

Adds the agent heartbeat columns to ``ingest_api_keys``:
  last_seen_at      - last heartbeat or ingest request of the key
  agent_hostname    - host reported by the agent
  agent_version     - agent version reported by the agent
  events_received   - count of events accepted for this key
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0002'
down_revision: Union[str, None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('ingest_api_keys', schema=None) as batch_op:
        batch_op.add_column(sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('agent_hostname', sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column('agent_version', sa.String(length=32), nullable=True))
        batch_op.add_column(
            sa.Column('events_received', sa.Integer(), nullable=False, server_default='0')
        )


def downgrade() -> None:
    with op.batch_alter_table('ingest_api_keys', schema=None) as batch_op:
        batch_op.drop_column('events_received')
        batch_op.drop_column('agent_version')
        batch_op.drop_column('agent_hostname')
        batch_op.drop_column('last_seen_at')
