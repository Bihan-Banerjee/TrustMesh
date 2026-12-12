"""A durable job queue on a Redis stream with a consumer group.

Why a stream: entries persist until acknowledged, a consumer group hands each
entry to one worker, and entries a worker took but never acknowledged stay in the
group's pending list where another worker can claim them. That gives
at-least-once delivery and crash recovery with nothing beyond Redis itself.

Keys (``prefix`` defaults to ``trustmesh``):

- ``{prefix}:jobs`` the stream of jobs, read by the ``workers`` consumer group.
- ``{prefix}:jobs:delayed`` a sorted set of retries, scored by when they are due.
- ``{prefix}:jobs:dead`` a stream of jobs that exhausted their attempts.
- ``{prefix}:workers:{name}`` a short-lived presence key per running worker.

Delivery is at-least-once, so a job can be delivered twice (for example when a
worker is presumed dead but was only slow). The database run state makes that
safe: a worker must claim the run before doing any work, and only the current
attempt can record a result (see :mod:`trustmesh.store.runs`).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import redis

GROUP = "workers"
_FIELDS = ("run_id", "environment_id", "kind")


@dataclass(frozen=True)
class JobMessage:
    """One job: which run to execute, for which environment, of which kind."""

    run_id: str
    environment_id: str
    kind: str
    message_id: str = ""
    # True when redelivered from a worker that stopped heartbeating.
    reclaimed: bool = False

    def fields(self) -> dict[str, str]:
        return {
            "run_id": self.run_id,
            "environment_id": self.environment_id,
            "kind": self.kind,
        }

    def member(self) -> str:
        """A stable encoding, used as the delayed-retry sorted-set member."""

        return json.dumps(self.fields(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def parse(
        cls, message_id: str, fields: dict[str, str] | None, *, reclaimed: bool = False
    ) -> JobMessage | None:
        """Build a message from a stream entry; None when it is malformed."""

        if not fields or any(not fields.get(name) for name in _FIELDS):
            return None
        return cls(
            run_id=fields["run_id"],
            environment_id=fields["environment_id"],
            kind=fields["kind"],
            message_id=message_id,
            reclaimed=reclaimed,
        )


@dataclass(frozen=True)
class QueueStats:
    waiting: int
    in_flight: int
    delayed: int
    dead: int
    workers: list[dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "waiting": self.waiting,
            "in_flight": self.in_flight,
            "delayed": self.delayed,
            "dead": self.dead,
            "workers": self.workers,
        }


class RedisJobQueue:
    """Enqueue, deliver, acknowledge, delay, and dead-letter jobs on Redis."""

    def __init__(self, client: redis.Redis, prefix: str = "trustmesh") -> None:
        self.client = client
        self.prefix = prefix
        self.stream = f"{prefix}:jobs"
        self.delayed_key = f"{prefix}:jobs:delayed"
        self.dead_stream = f"{prefix}:jobs:dead"
        self._group_ready = False

    @classmethod
    def from_url(cls, url: str, prefix: str = "trustmesh") -> RedisJobQueue:
        import redis as redis_lib

        client = redis_lib.Redis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=30,
            health_check_interval=30,
        )
        return cls(client, prefix)

    # -- setup and health ---------------------------------------------------------

    def ensure_group(self) -> None:
        """Create the stream and consumer group if missing (idempotent).

        The group starts at the beginning of the stream, so jobs enqueued before
        any worker ever ran are still delivered.
        """

        if self._group_ready:
            return
        import redis as redis_lib

        try:
            self.client.xgroup_create(self.stream, GROUP, id="0", mkstream=True)
        except redis_lib.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._group_ready = True

    def ping(self) -> bool:
        return bool(self.client.ping())

    def close(self) -> None:
        self.client.close()

    # -- producing ------------------------------------------------------------------

    def enqueue(self, run_id: str, environment_id: str, kind: str) -> str:
        """Append a job and return its stream id."""

        self.ensure_group()
        message = JobMessage(run_id, environment_id, kind)
        return str(self.client.xadd(self.stream, message.fields()))  # type: ignore[arg-type]

    # -- consuming ------------------------------------------------------------------

    def read(self, consumer: str, count: int, block_ms: int) -> list[JobMessage]:
        """New jobs for ``consumer``; waits up to ``block_ms`` when there are none.

        Malformed entries are acknowledged and dropped so they cannot block the
        queue.
        """

        self.ensure_group()
        response: Any = self.client.xreadgroup(
            GROUP, consumer, {self.stream: ">"}, count=count, block=block_ms or None
        )
        messages: list[JobMessage] = []
        for _stream, entries in response or []:
            for message_id, fields in entries:
                parsed = JobMessage.parse(message_id, fields)
                if parsed is None:
                    self.ack(message_id)
                else:
                    messages.append(parsed)
        return messages

    def reclaim(self, consumer: str, min_idle_ms: int, count: int) -> list[JobMessage]:
        """Take over jobs whose owner has not heartbeat for ``min_idle_ms``."""

        self.ensure_group()
        response: Any = self.client.xautoclaim(
            self.stream,
            GROUP,
            consumer,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count,
        )
        entries = response[1] if len(response) > 1 else []
        messages: list[JobMessage] = []
        for message_id, fields in entries:
            parsed = JobMessage.parse(message_id, fields, reclaimed=True)
            if parsed is None:
                self.ack(message_id)
            else:
                messages.append(parsed)
        return messages

    def touch(self, consumer: str, message_ids: list[str]) -> None:
        """Heartbeat: reset the idle time of jobs ``consumer`` is still running."""

        if message_ids:
            ids: list[Any] = list(message_ids)
            self.client.xclaim(
                self.stream,
                GROUP,
                consumer,
                min_idle_time=0,
                message_ids=ids,
                justid=True,
            )

    def ack(self, message_id: str) -> None:
        """Acknowledge a finished job and remove it from the stream."""

        pipe = self.client.pipeline(transaction=True)
        pipe.xack(self.stream, GROUP, message_id)
        pipe.xdel(self.stream, message_id)
        pipe.execute()

    # -- retries and dead letters ---------------------------------------------------

    def schedule(self, message: JobMessage, delay_seconds: float) -> None:
        """Deliver ``message`` again after ``delay_seconds``."""

        self.client.zadd(
            self.delayed_key, {message.member(): time.time() + delay_seconds}
        )

    def promote_due(self, now: float | None = None, limit: int = 100) -> int:
        """Move retries that are due back onto the stream. Returns how many moved.

        Each move is a WATCH/MULTI transaction, so when several workers promote at
        once every retry is enqueued exactly once.
        """

        import redis as redis_lib

        now = time.time() if now is None else now
        due: Any = self.client.zrangebyscore(
            self.delayed_key, "-inf", now, start=0, num=limit
        )
        moved = 0
        for member in due:
            try:
                fields = json.loads(member)
            except ValueError:
                self.client.zrem(self.delayed_key, member)
                continue
            with self.client.pipeline() as raw_pipe:
                pipe: Any = raw_pipe  # redis-py leaves watch() untyped
                try:
                    pipe.watch(self.delayed_key)
                    if pipe.zscore(self.delayed_key, member) is None:
                        continue  # another worker promoted it
                    pipe.multi()
                    pipe.zrem(self.delayed_key, member)
                    pipe.xadd(self.stream, fields)
                    pipe.execute()
                    moved += 1
                except redis_lib.WatchError:
                    continue
        return moved

    def next_due_in(self) -> float | None:
        """Seconds until the next delayed retry is due (None when there are none)."""

        first: Any = self.client.zrange(self.delayed_key, 0, 0, withscores=True)
        if not first:
            return None
        return max(0.0, float(first[0][1]) - time.time())

    def dead_letter(self, message: JobMessage, reason: str, attempts: int) -> None:
        """Record a job that will not be retried, for inspection and requeue."""

        entry: dict[Any, Any] = {
            **message.fields(),
            "reason": reason[:1000],
            "attempts": str(attempts),
            "failed_at": f"{time.time():.3f}",
        }
        self.client.xadd(self.dead_stream, entry)

    def dead_letters(self, count: int = 100) -> list[dict[str, str]]:
        entries: Any = self.client.xrange(self.dead_stream, count=count)
        return [{"id": message_id, **fields} for message_id, fields in entries]

    def remove_dead(self, dead_id: str) -> None:
        self.client.xdel(self.dead_stream, dead_id)

    # -- workers and stats ----------------------------------------------------------

    def register_worker(self, name: str, info: dict[str, Any], ttl_seconds: int) -> None:
        self.client.set(f"{self.prefix}:workers:{name}", json.dumps(info), ex=ttl_seconds)

    def unregister_worker(self, name: str) -> None:
        self.client.delete(f"{self.prefix}:workers:{name}")

    def live_workers(self) -> list[dict[str, Any]]:
        workers: list[dict[str, Any]] = []
        keys: Any = list(
            self.client.scan_iter(match=f"{self.prefix}:workers:*", count=100)
        )
        for key in sorted(keys):
            raw: Any = self.client.get(key)
            if raw:
                try:
                    workers.append(json.loads(raw))
                except ValueError:
                    continue
        return workers

    def stats(self) -> QueueStats:
        self.ensure_group()
        length = int(self.client.xlen(self.stream))
        pending: Any = self.client.xpending(self.stream, GROUP)
        in_flight = int(pending.get("pending", 0)) if isinstance(pending, dict) else 0
        return QueueStats(
            waiting=max(0, length - in_flight),
            in_flight=in_flight,
            delayed=int(self.client.zcard(self.delayed_key)),
            dead=int(self.client.xlen(self.dead_stream)),
            workers=self.live_workers(),
        )
