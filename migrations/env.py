"""Alembic migration environment for TrustMesh.

The connection string comes from the ``sqlalchemy.url`` option when one is set
(for example in tests or on the command line) and otherwise from
``TRUSTMESH_DATABASE_URL`` via the central settings, so there is a single source of
truth. ``target_metadata`` is the ORM metadata, which lets ``--autogenerate`` diff
future model changes against the live schema.
"""

from __future__ import annotations

from alembic import context
from sqlalchemy import engine_from_config, pool

from trustmesh.config import get_settings
from trustmesh.store.db import Base

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    return config.get_main_option("sqlalchemy.url") or get_settings().database_url


def run_migrations_offline() -> None:
    context.configure(
        url=_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    config.set_main_option("sqlalchemy.url", _url())
    section = config.get_section(config.config_ini_section) or {}
    connectable = engine_from_config(
        section, prefix="sqlalchemy.", poolclass=pool.NullPool
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
