"""Scheduled scans, alert integrations, and the notification ledger.

Revision ID: 0004_schedules
Revises: 0003_run_jobs
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_schedules"
down_revision = "0003_run_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A service started before this migration ran creates the tables itself
    # (SQLAlchemy create_all), so only create the ones that are missing.
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "schedules" not in existing:
        op.create_table(
            "schedules",
            sa.Column("id", sa.String(32), primary_key=True),
            sa.Column("tenant", sa.String(128), nullable=False),
            sa.Column("name", sa.String(256), nullable=False),
            sa.Column("environment_id", sa.String(256), nullable=False),
            sa.Column("cron", sa.String(128), nullable=False),
            sa.Column("source", sa.Text(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_status", sa.String(16), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("last_summary", sa.Text(), nullable=True),
            sa.Column("fingerprints", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_schedules_tenant", "schedules", ["tenant"])
        op.create_index("ix_schedules_due", "schedules", ["enabled", "next_run_at"])
    if "integrations" not in existing:
        op.create_table(
            "integrations",
            sa.Column("id", sa.String(32), primary_key=True),
            sa.Column("tenant", sa.String(128), nullable=False),
            sa.Column("kind", sa.String(32), nullable=False),
            sa.Column("name", sa.String(256), nullable=False),
            sa.Column("settings", sa.Text(), nullable=False),
            sa.Column("secret", sa.Text(), nullable=False),
            sa.Column("min_severity", sa.String(16), nullable=False),
            sa.Column("renotify_days", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("last_delivery_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_integrations_tenant", "integrations", ["tenant"])
    if "notifications" not in existing:
        op.create_table(
            "notifications",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("tenant", sa.String(128), nullable=False),
            sa.Column("integration_id", sa.String(32), nullable=False),
            sa.Column("fingerprint", sa.String(64), nullable=False),
            sa.Column("environment_id", sa.String(256), nullable=False),
            sa.Column("severity", sa.String(16), nullable=False),
            sa.Column("sent_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index(
            "ix_notifications_integration_fingerprint",
            "notifications",
            ["integration_id", "fingerprint"],
        )


def downgrade() -> None:
    op.drop_table("notifications")
    op.drop_table("integrations")
    op.drop_table("schedules")
