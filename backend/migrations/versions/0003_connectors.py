"""connectors for real actions

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-15 10:15:00.000000

Adds the per-organisation connector table and records the connector used on
each execution and each execution audit row:

  connectors          - webhook or command connector settings (secrets are
                        sealed inside config; the API never returns them)
  action_executions   - connector_id, connector_name, connector_type
  execution_audit     - connector_id, connector_name, error
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0003'
down_revision: Union[str, None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'connectors',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('org_id', sa.Integer(), nullable=False),
        sa.Column('type', sa.String(length=16), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('dry_run', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('allow_analysts', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('created_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_tested_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_test_success', sa.Boolean(), nullable=True),
        sa.Column('last_test_message', sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(['org_id'], ['organisations.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('connectors', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_connectors_org_id'), ['org_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_connectors_type'), ['type'], unique=False)

    with op.batch_alter_table('action_executions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('connector_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('connector_name', sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column('connector_type', sa.String(length=16), nullable=True))
        batch_op.create_index(batch_op.f('ix_action_executions_connector_id'), ['connector_id'], unique=False)

    with op.batch_alter_table('execution_audit', schema=None) as batch_op:
        batch_op.add_column(sa.Column('connector_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('connector_name', sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column('error', sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('execution_audit', schema=None) as batch_op:
        batch_op.drop_column('error')
        batch_op.drop_column('connector_name')
        batch_op.drop_column('connector_id')

    with op.batch_alter_table('action_executions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_action_executions_connector_id'))
        batch_op.drop_column('connector_type')
        batch_op.drop_column('connector_name')
        batch_op.drop_column('connector_id')

    with op.batch_alter_table('connectors', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_connectors_type'))
        batch_op.drop_index(batch_op.f('ix_connectors_org_id'))
        batch_op.drop_table('connectors')
