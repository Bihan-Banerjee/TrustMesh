"""Rate limiters for the HTTP edge: a bounded in-memory one and a Redis one.

Both answer one question, :meth:`RateLimiter.hit`: may this bucket make another
request in the current window, and if not, how long until it may?

Buckets are chosen by the auth middleware, never by raw client input:

* ``key:<key id>``      an authenticated API key (the key id is a digest prefix)
* ``ip:<address>``      unauthenticated traffic in open mode
* ``authfail:<address>`` failed authentications, so keys cannot be brute forced

Because an invalid key never gets a bucket of its own, a client cannot grow the
limiter's memory by inventing keys. The in-memory limiter is additionally capped at
``max_buckets`` (least recently used buckets are evicted) and sweeps idle buckets.

The Redis limiter uses a fixed window per bucket (``INCR`` plus ``EXPIRE``), which
holds across every replica that shares the Redis. If Redis is unreachable it fails
**open** (the request is allowed) and records the error, because availability of a
read-mostly analysis API matters more than strict throttling for a moment; the
gateway in front of the service remains the first line of defence.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque
from typing import Any, Protocol

from trustmesh.obs.logging import get_logger

log = get_logger("trustmesh.ratelimit")


class RateLimiter(Protocol):
    limit: int
    window: int

    async def hit(self, bucket: str, limit: int | None = None) -> tuple[bool, int]:
        """Record a request; return ``(allowed, retry_after_seconds)``."""
        ...

    async def close(self) -> None: ...


class MemoryRateLimiter:
    """Sliding-window limiter for a single process, bounded in memory."""

    def __init__(
        self,
        limit: int,
        window: int,
        max_buckets: int = 10_000,
        clock: Any = time.monotonic,
    ) -> None:
        self.limit = limit
        self.window = window
        self.max_buckets = max_buckets
        self._clock = clock
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._last_sweep = clock()
        self.evictions = 0

    def __len__(self) -> int:
        return len(self._hits)

    async def hit(self, bucket: str, limit: int | None = None) -> tuple[bool, int]:
        # No awaits inside: on the event loop this whole method is atomic.
        limit = limit or self.limit
        now = self._clock()
        self._maybe_sweep(now)
        hits = self._hits.get(bucket)
        if hits is None:
            while len(self._hits) >= self.max_buckets:
                self._hits.popitem(last=False)
                self.evictions += 1
            hits = deque()
            self._hits[bucket] = hits
        else:
            self._hits.move_to_end(bucket)
        cutoff = now - self.window
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= limit:
            retry_after = max(1, math.ceil(self.window - (now - hits[0])))
            return False, retry_after
        hits.append(now)
        return True, 0

    def _maybe_sweep(self, now: float) -> None:
        """Drop buckets with no hits inside the window (at most once per window)."""

        if now - self._last_sweep < self.window:
            return
        self._last_sweep = now
        cutoff = now - self.window
        idle = [
            name for name, hits in self._hits.items() if not hits or hits[-1] <= cutoff
        ]
        for name in idle:
            del self._hits[name]

    async def close(self) -> None:
        return None


class RedisRateLimiter:
    """Fixed-window limiter shared by all replicas through Redis."""

    def __init__(
        self,
        limit: int,
        window: int,
        client: Any,
        prefix: str = "trustmesh:rl",
        clock: Any = time.time,
    ) -> None:
        self.limit = limit
        self.window = window
        self._client = client
        self._prefix = prefix
        self._clock = clock
        self.errors = 0

    @classmethod
    def from_url(cls, url: str, limit: int, window: int) -> RedisRateLimiter:
        try:
            from redis.asyncio import Redis
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise RuntimeError(
                "TRUSTMESH_RATE_LIMIT_BACKEND=redis needs the 'redis' extra: "
                "pip install 'trustmesh[redis]'"
            ) from exc
        client = Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)
        return cls(limit, window, client)

    async def hit(self, bucket: str, limit: int | None = None) -> tuple[bool, int]:
        limit = limit or self.limit
        now = self._clock()
        window_index = int(now // self.window)
        key = f"{self._prefix}:{bucket}:{window_index}"
        try:
            pipe = self._client.pipeline(transaction=True)
            pipe.incr(key)
            pipe.expire(key, self.window + 1)
            count, _ = await pipe.execute()
        except Exception as exc:  # fail open, see module docstring
            self.errors += 1
            log.warning("rate_limit_backend_error", error=str(exc))
            from trustmesh.obs.metrics import RATE_LIMIT_BACKEND_ERRORS

            RATE_LIMIT_BACKEND_ERRORS.inc()
            return True, 0
        if int(count) > limit:
            retry_after = max(1, math.ceil((window_index + 1) * self.window - now))
            return False, retry_after
        return True, 0

    async def close(self) -> None:
        close = getattr(self._client, "aclose", None) or getattr(
            self._client, "close", None
        )
        if close is not None:
            result = close()
            if hasattr(result, "__await__"):
                await result
