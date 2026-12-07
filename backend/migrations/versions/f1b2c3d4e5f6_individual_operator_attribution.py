"""add individual operator attribution fields

Revision ID: f1b2c3d4e5f6
Revises: e7f1a2b3c4d5
Create Date: 2026-12-07 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f1b2c3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "e7f1a2b3c4d5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("investigation_jobs", sa.Column("requested_by_name", sa.String(), nullable=True))
    op.add_column("investigation_jobs", sa.Column("requested_by_role", sa.String(), nullable=True))
    op.add_column("investigation_jobs", sa.Column("requested_by_type", sa.String(), nullable=True))
    op.add_column("containment_candidates", sa.Column("initiator_id", sa.String(), nullable=True))
    op.add_column("containment_candidates", sa.Column("initiator_role", sa.String(), nullable=True))
    op.add_column("containment_candidates", sa.Column("initiator_type", sa.String(), nullable=True))
    op.create_index("ix_containment_candidates_initiator_id", "containment_candidates", ["initiator_id"])
    op.add_column("action_executions", sa.Column("approved_by_role", sa.String(), nullable=True))
    op.add_column("action_executions", sa.Column("executed_by", sa.String(), nullable=True))
    op.add_column("action_executions", sa.Column("executed_by_role", sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column("action_executions", "executed_by_role")
    op.drop_column("action_executions", "executed_by")
    op.drop_column("action_executions", "approved_by_role")
    op.drop_index("ix_containment_candidates_initiator_id", table_name="containment_candidates")
    op.drop_column("containment_candidates", "initiator_type")
    op.drop_column("containment_candidates", "initiator_role")
    op.drop_column("containment_candidates", "initiator_id")
    op.drop_column("investigation_jobs", "requested_by_type")
    op.drop_column("investigation_jobs", "requested_by_role")
    op.drop_column("investigation_jobs", "requested_by_name")
