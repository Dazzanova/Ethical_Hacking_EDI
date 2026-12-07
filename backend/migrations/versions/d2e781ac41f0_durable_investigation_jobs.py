"""durable asynchronous investigation jobs

Revision ID: d2e781ac41f0
Revises: c5a1f3d9e2b7
Create Date: 2026-12-07 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "d2e781ac41f0"
down_revision: Union[str, Sequence[str], None] = "c5a1f3d9e2b7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for table in ("tool_calls", "evidence", "decisions", "audit_trails"):
        op.add_column(table, sa.Column("investigation_job_id", sa.String(), nullable=True))
    op.create_index("ix_tool_calls_investigation_job_id", "tool_calls", ["investigation_job_id"])
    op.create_index("ix_evidence_investigation_job_id", "evidence", ["investigation_job_id"])
    op.create_index("ix_decisions_investigation_job_id", "decisions", ["investigation_job_id"], unique=True)
    op.create_index("ix_audit_trails_investigation_job_id", "audit_trails", ["investigation_job_id"])
    op.create_table(
        "investigation_jobs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.String(), nullable=False),
        sa.Column("alert_id", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("scoring_method", sa.String(), nullable=False),
        sa.Column("requested_by", sa.String(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("progress", sa.Float(), nullable=False),
        sa.Column("current_stage", sa.String(), nullable=False),
        sa.Column("tool_states", sa.Text(), nullable=False),
        sa.Column("partial_evidence", sa.Text(), nullable=False),
        sa.Column("result", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False),
        sa.Column("lease_owner", sa.String(), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(), nullable=True),
        sa.Column("next_retry_at", sa.DateTime(), nullable=True),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigation_jobs_id", "investigation_jobs", ["id"])
    op.create_index("ix_investigation_jobs_job_id", "investigation_jobs", ["job_id"], unique=True)
    op.create_index("ix_investigation_jobs_alert_id", "investigation_jobs", ["alert_id"])
    op.create_index("ix_investigation_jobs_status", "investigation_jobs", ["status"])
    op.create_index("ix_investigation_jobs_lease_expires_at", "investigation_jobs", ["lease_expires_at"])
    op.create_index("ix_investigation_jobs_next_retry_at", "investigation_jobs", ["next_retry_at"])
    op.create_table(
        "investigation_job_request_keys",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("idempotency_key", sa.String(), nullable=False),
        sa.Column("job_id", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["job_id"], ["investigation_jobs.job_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigation_job_request_keys_id", "investigation_job_request_keys", ["id"])
    op.create_index("ix_investigation_job_request_keys_idempotency_key", "investigation_job_request_keys", ["idempotency_key"], unique=True)
    op.create_index("ix_investigation_job_request_keys_job_id", "investigation_job_request_keys", ["job_id"])
    op.create_index(
        "uq_investigation_jobs_active_alert",
        "investigation_jobs",
        ["alert_id"],
        unique=True,
        sqlite_where=sa.text("status IN ('QUEUED', 'RUNNING')"),
        postgresql_where=sa.text("status IN ('QUEUED', 'RUNNING')"),
    )


def downgrade() -> None:
    for name in (
        "ix_investigation_job_request_keys_job_id",
        "ix_investigation_job_request_keys_idempotency_key",
        "ix_investigation_job_request_keys_id",
    ):
        op.drop_index(name, table_name="investigation_job_request_keys")
    op.drop_table("investigation_job_request_keys")
    op.drop_index("uq_investigation_jobs_active_alert", table_name="investigation_jobs")
    for name in (
        "ix_investigation_jobs_next_retry_at",
        "ix_investigation_jobs_lease_expires_at",
        "ix_investigation_jobs_status",
        "ix_investigation_jobs_alert_id",
        "ix_investigation_jobs_job_id",
        "ix_investigation_jobs_id",
    ):
        op.drop_index(name, table_name="investigation_jobs")
    op.drop_table("investigation_jobs")
    op.drop_index("ix_audit_trails_investigation_job_id", table_name="audit_trails")
    op.drop_index("ix_decisions_investigation_job_id", table_name="decisions")
    op.drop_index("ix_evidence_investigation_job_id", table_name="evidence")
    op.drop_index("ix_tool_calls_investigation_job_id", table_name="tool_calls")
    for table in ("audit_trails", "decisions", "evidence", "tool_calls"):
        op.drop_column(table, "investigation_job_id")
