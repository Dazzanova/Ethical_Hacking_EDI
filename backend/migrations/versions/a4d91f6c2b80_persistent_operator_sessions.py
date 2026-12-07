"""persistent operator sessions and assertion replay protection

Revision ID: a4d91f6c2b80
Revises: f1b2c3d4e5f6
Create Date: 2026-12-07 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a4d91f6c2b80"
down_revision: Union[str, Sequence[str], None] = "f1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "operator_identities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("operator_id", sa.String(), nullable=False),
        sa.Column("issuer", sa.String(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
    )
    op.create_index("ix_operator_identities_id", "operator_identities", ["id"])
    op.create_index("ix_operator_identities_operator_id", "operator_identities", ["operator_id"], unique=True)
    op.create_table(
        "operator_sessions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("session_id_hash", sa.String(length=64), nullable=False),
        sa.Column("operator_id", sa.String(), sa.ForeignKey("operator_identities.operator_id"), nullable=False),
        sa.Column("issuer", sa.String(), nullable=False),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("csrf_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("last_activity_at", sa.DateTime(), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_by", sa.String(), nullable=True),
        sa.Column("revoke_reason", sa.String(), nullable=True),
    )
    op.create_index("ix_operator_sessions_id", "operator_sessions", ["id"])
    op.create_index("ix_operator_sessions_session_id_hash", "operator_sessions", ["session_id_hash"], unique=True)
    op.create_index("ix_operator_sessions_operator_id", "operator_sessions", ["operator_id"])
    op.create_index("ix_operator_sessions_absolute_expires_at", "operator_sessions", ["absolute_expires_at"])
    op.create_index("ix_operator_sessions_idle_expires_at", "operator_sessions", ["idle_expires_at"])
    op.create_index("ix_operator_sessions_revoked_at", "operator_sessions", ["revoked_at"])
    op.create_table(
        "consumed_operator_assertions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("jti_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_consumed_operator_assertions_id", "consumed_operator_assertions", ["id"])
    op.create_index("ix_consumed_operator_assertions_jti_hash", "consumed_operator_assertions", ["jti_hash"], unique=True)
    op.create_index("ix_consumed_operator_assertions_expires_at", "consumed_operator_assertions", ["expires_at"])


def downgrade() -> None:
    op.drop_table("consumed_operator_assertions")
    op.drop_table("operator_sessions")
    op.drop_table("operator_identities")
