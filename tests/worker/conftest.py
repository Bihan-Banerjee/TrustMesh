"""Shared fixtures for the job queue and worker tests (fakeredis + SQLite)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import fakeredis
import pytest

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database, save_environment
from trustmesh.worker.queue import RedisJobQueue


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(url=f"sqlite:///{tmp_path / 'jobs.db'}")
    save_environment(database, build_starter_org())
    return database


@pytest.fixture
def redis_client() -> Iterator[fakeredis.FakeRedis]:
    client = fakeredis.FakeRedis(server=fakeredis.FakeServer(), decode_responses=True)
    yield client
    client.close()


@pytest.fixture
def queue(redis_client: fakeredis.FakeRedis) -> RedisJobQueue:
    return RedisJobQueue(redis_client, prefix="test")
