"""Migrations against a real Postgres: concurrent upgraders and adoption.

Skipped unless ``TRUSTMESH_TEST_POSTGRES_URL`` points at a disposable database
(CI provides one). Every test drops the TrustMesh tables before and after.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator

import pytest

URL = os.environ.get("TRUSTMESH_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TRUSTMESH_TEST_POSTGRES_URL not set")


def _reset(url: str) -> None:
    import sqlalchemy as sa

    engine = sa.create_engine(url)
    with engine.begin() as connection:
        connection.execute(sa.text("DROP SCHEMA public CASCADE"))
        connection.execute(sa.text("CREATE SCHEMA public"))
    engine.dispose()


@pytest.fixture
def url() -> Iterator[str]:
    assert URL
    _reset(URL)
    yield URL
    _reset(URL)


def test_concurrent_upgrades_serialize(url: str) -> None:
    from trustmesh.store.migrate import head_revision, upgrade_database

    results: list[object] = []
    errors: list[BaseException] = []

    def upgrade() -> None:
        try:
            results.append(upgrade_database(url))
        except BaseException as exc:  # collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=upgrade) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert not errors, errors
    changed = [r for r in results if getattr(r, "changed", False)]
    assert len(changed) == 1, "exactly one upgrader should have migrated"
    assert all(getattr(r, "after", None) == head_revision() for r in results)


def test_adopts_a_service_created_postgres_database(url: str) -> None:
    from trustmesh.store import Database
    from trustmesh.store.migrate import migration_status, upgrade_database

    Database(url=url).engine.dispose()
    assert migration_status(url).unversioned_tables
    assert upgrade_database(url).adopted
    assert migration_status(url).up_to_date
    assert Database(url=url).schema_problems() == []
