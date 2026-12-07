"""add investigation job lease token

Revision ID: e7f1a2b3c4d5
Revises: d2e781ac41f0
Create Date: 2026-12-07 00:00:00.000000

The lease token is a per-claim fencing value. It rotates on every claim so a
worker whose lease expired cannot write progress, persist artifacts or finalize
the job after another worker has taken ownership.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e7f1a2b3c4d5"
down_revision: Union[str, Sequence[str], None] = "d2e781ac41f0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "investigation_jobs",
        sa.Column("lease_token", sa.String(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("investigation_jobs", "lease_token")
