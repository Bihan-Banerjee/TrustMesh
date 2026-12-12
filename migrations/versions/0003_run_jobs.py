"""Job bookkeeping for runs: kind, attempts, owner, timestamps.

Revision ID: 0003_run_jobs
Revises: 0002_audit_events
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_run_jobs"
down_revision = "0002_audit_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A service started before this migration ran creates the table itself
    # (SQLAlchemy create_all), so only create it when it is not already there.
    if "run_jobs" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "run_jobs",
        sa.Column("run_id", sa.String(64), sa.ForeignKey("runs.id"), primary_key=True),
        sa.Column("kind", sa.String(16), nullable=False, server_default="analyze"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("claimed_by", sa.String(128), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("run_jobs")
