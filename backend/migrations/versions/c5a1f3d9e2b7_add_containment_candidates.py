"""add containment candidates

Revision ID: c5a1f3d9e2b7
Revises: 8c94c4fa386b
Create Date: 2026-12-06 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c5a1f3d9e2b7'
down_revision: Union[str, Sequence[str], None] = '8c94c4fa386b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'containment_candidates',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('candidate_id', sa.String(), nullable=False),
        sa.Column('alert_id', sa.String(), nullable=False),
        sa.Column('decision_id', sa.Integer(), nullable=True),
        sa.Column('status', sa.String(), nullable=True),
        sa.Column('classification', sa.String(), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('asset_criticality', sa.Float(), nullable=False),
        sa.Column('techniques', sa.Text(), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('is_evaluation', sa.Boolean(), nullable=True),
        sa.Column('evaluation_run_id', sa.String(), nullable=True),
        sa.Column('requested_at', sa.String(), nullable=True),
        sa.Column('resolved_at', sa.String(), nullable=True),
        sa.Column('resolved_by', sa.String(), nullable=True),
        sa.Column('resolution_note', sa.Text(), nullable=True),
        sa.Column('execution_id', sa.String(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        op.f('ix_containment_candidates_id'),
        'containment_candidates',
        ['id'],
        unique=False,
    )
    op.create_index(
        op.f('ix_containment_candidates_candidate_id'),
        'containment_candidates',
        ['candidate_id'],
        unique=True,
    )
    op.create_index(
        op.f('ix_containment_candidates_alert_id'),
        'containment_candidates',
        ['alert_id'],
        unique=False,
    )
    op.create_index(
        op.f('ix_containment_candidates_decision_id'),
        'containment_candidates',
        ['decision_id'],
        unique=False,
    )
    op.create_index(
        op.f('ix_containment_candidates_status'),
        'containment_candidates',
        ['status'],
        unique=False,
    )
    op.create_index(
        op.f('ix_containment_candidates_is_evaluation'),
        'containment_candidates',
        ['is_evaluation'],
        unique=False,
    )
    op.create_index(
        op.f('ix_containment_candidates_evaluation_run_id'),
        'containment_candidates',
        ['evaluation_run_id'],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        op.f('ix_containment_candidates_evaluation_run_id'),
        table_name='containment_candidates',
    )
    op.drop_index(
        op.f('ix_containment_candidates_is_evaluation'),
        table_name='containment_candidates',
    )
    op.drop_index(
        op.f('ix_containment_candidates_status'),
        table_name='containment_candidates',
    )
    op.drop_index(
        op.f('ix_containment_candidates_decision_id'),
        table_name='containment_candidates',
    )
    op.drop_index(
        op.f('ix_containment_candidates_alert_id'),
        table_name='containment_candidates',
    )
    op.drop_index(
        op.f('ix_containment_candidates_candidate_id'),
        table_name='containment_candidates',
    )
    op.drop_index(
        op.f('ix_containment_candidates_id'),
        table_name='containment_candidates',
    )
    op.drop_table('containment_candidates')
