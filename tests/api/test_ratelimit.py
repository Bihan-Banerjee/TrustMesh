"""Rate limiting: bounded memory, auth-first buckets, brute-force throttling, Redis."""

from __future__ import annotations

import asyncio
from pathlib import Path

import fakeredis
import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.api.keys import config_entry
from trustmesh.api.ratelimit import MemoryRateLimiter, RedisRateLimiter
from trustmesh.store import Database


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _run(coro):  # type: ignore[no-untyped-def]
    return asyncio.run(coro)


def _client(tmp_path: Path, name: str) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / f'{name}.db'}")
    return TestClient(create_app(db=db, synchronous=True))


def test_memory_limiter_sliding_window() -> None:
    clock = FakeClock()
    limiter = MemoryRateLimiter(limit=2, window=10, clock=clock)
    assert _run(limiter.hit("a")) == (True, 0)
    assert _run(limiter.hit("a")) == (True, 0)
    allowed, retry = _run(limiter.hit("a"))
    assert not allowed and 1 <= retry <= 10
    clock.now += 10.5
    assert _run(limiter.hit("a"))[0]


def test_memory_limiter_is_bounded() -> None:
    limiter = MemoryRateLimiter(limit=5, window=60, max_buckets=100)

    async def flood() -> None:
        # One event loop for every hit: a loop per hit is slow on Windows.
        for index in range(10_000):
            await limiter.hit(f"ip:10.0.{index // 256}.{index % 256}")

    _run(flood())
    assert len(limiter) <= 100
    assert limiter.evictions >= 9_900


def test_memory_limiter_sweeps_idle_buckets() -> None:
    clock = FakeClock()
    limiter = MemoryRateLimiter(limit=5, window=10, clock=clock)
    for index in range(50):
        _run(limiter.hit(f"b{index}"))
    clock.now += 30
    _run(limiter.hit("fresh"))
    assert len(limiter) == 1


def test_per_call_limit_override() -> None:
    limiter = MemoryRateLimiter(limit=100, window=60)
    assert _run(limiter.hit("x", limit=1))[0]
    assert not _run(limiter.hit("x", limit=1))[0]


def test_invented_keys_do_not_create_buckets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_API_KEYS", config_entry("real", "t"))
    monkeypatch.setenv("TRUSTMESH_AUTH_FAILURE_LIMIT", "1000")
    client = _client(tmp_path, "invented")
    for index in range(300):
        assert (
            client.get(
                "/environments", headers={"X-API-Key": f"guess-{index}"}
            ).status_code
            == 401
        )
    limiter = client.app.state.rate_limiter  # type: ignore[attr-defined]
    assert isinstance(limiter, MemoryRateLimiter)
    # All failures share one per-IP bucket: no growth per invented key.
    assert len(limiter) == 1


def test_failed_auth_is_throttled_per_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_API_KEYS", config_entry("real", "t"))
    monkeypatch.setenv("TRUSTMESH_AUTH_FAILURE_LIMIT", "3")
    client = _client(tmp_path, "bruteforce")
    codes = [
        client.get("/environments", headers={"X-API-Key": "x"}).status_code
        for _ in range(5)
    ]
    assert codes == [401, 401, 401, 429, 429]
    blocked = client.get("/environments", headers={"X-API-Key": "x"})
    assert "Retry-After" in blocked.headers


def test_limits_are_per_key_not_per_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "TRUSTMESH_API_KEYS", f"{config_entry('ka', 'a')},{config_entry('kb', 'b')}"
    )
    monkeypatch.setenv("TRUSTMESH_RATE_LIMIT", "2")
    client = _client(tmp_path, "perkey")
    a, b = {"X-API-Key": "ka"}, {"X-API-Key": "kb"}
    assert [client.get("/environments", headers=a).status_code for _ in range(3)] == [
        200,
        200,
        429,
    ]
    # Same client IP, different key: its own budget.
    assert client.get("/environments", headers=b).status_code == 200


def test_ops_endpoints_are_never_limited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_RATE_LIMIT", "1")
    client = _client(tmp_path, "ops")
    for _ in range(5):
        assert client.get("/healthz").status_code == 200
        assert client.get("/metrics").status_code == 200


def test_redis_limiter_is_shared_across_instances() -> None:
    server = fakeredis.FakeServer()
    clock = FakeClock()
    first = RedisRateLimiter(2, 60, fakeredis.FakeAsyncRedis(server=server), clock=clock)
    second = RedisRateLimiter(2, 60, fakeredis.FakeAsyncRedis(server=server), clock=clock)

    async def scenario() -> list[bool]:
        results = [
            (await first.hit("key:abc"))[0],
            (await second.hit("key:abc"))[0],
            (await first.hit("key:abc"))[0],
            (await second.hit("key:other"))[0],
        ]
        await first.close()
        await second.close()
        return results

    assert _run(scenario()) == [True, True, False, True]


def test_redis_limiter_resets_each_window() -> None:
    clock = FakeClock()
    limiter = RedisRateLimiter(1, 60, fakeredis.FakeAsyncRedis(), clock=clock)

    async def scenario() -> tuple[bool, bool, bool, int]:
        first = (await limiter.hit("k"))[0]
        allowed, retry = await limiter.hit("k")
        clock.now += 60
        third = (await limiter.hit("k"))[0]
        return first, allowed, third, retry

    first, second, third, retry = _run(scenario())
    assert first and not second and third
    assert 1 <= retry <= 60


def test_redis_outage_fails_open() -> None:
    class Broken:
        def pipeline(self, transaction: bool = True) -> object:
            raise ConnectionError("redis down")

    limiter = RedisRateLimiter(1, 60, Broken())
    assert _run(limiter.hit("k")) == (True, 0)
    assert _run(limiter.hit("k")) == (True, 0)
    assert limiter.errors == 2


def test_app_uses_redis_backend_when_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.setenv("TRUSTMESH_REDIS_URL", "redis://localhost:6399/0")
    client = _client(tmp_path, "redis")
    assert isinstance(client.app.state.rate_limiter, RedisRateLimiter)  # type: ignore[attr-defined]
