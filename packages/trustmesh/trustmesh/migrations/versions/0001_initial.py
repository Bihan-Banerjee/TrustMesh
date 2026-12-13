"""Initial schema: environments, runs, remediations, snapshots.

Revision ID: 0001_initial
Revises:
Create Date: 2026-10-15
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "environments",
        sa.Column("id", sa.String(256), primary_key=True),
        sa.Column("tenant", sa.String(128), nullable=False, server_default="default"),
        sa.Column("name", sa.String(512), nullable=False, server_default=""),
        sa.Column("captured_at", sa.String(64), nullable=True),
        sa.Column("document", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_environments_tenant", "environments", ["tenant"])

    op.create_table(
        "runs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(256),
            sa.ForeignKey("environments.id"),
            nullable=False,
        ),
        sa.Column("tenant", sa.String(128), nullable=False, server_default="default"),
        sa.Column("status", sa.String(32), nullable=False, server_default="queued"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("findings", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.create_index("ix_runs_tenant", "runs", ["tenant"])

    op.create_table(
        "remediations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(256),
            sa.ForeignKey("environments.id"),
            nullable=False,
        ),
        sa.Column("plan", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "snapshots",
        sa.Column("id", sa.String(96), primary_key=True),
        sa.Column("environment_id", sa.String(256), nullable=False),
        sa.Column("captured_at", sa.String(64), nullable=False),
        sa.Column("document", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_snapshots_environment_id", "snapshots", ["environment_id"])


def downgrade() -> None:
    op.drop_table("snapshots")
    op.drop_table("remediations")
    op.drop_table("runs")
    op.drop_table("environments")
