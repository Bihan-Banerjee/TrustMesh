"""The Redis stream job queue: delivery, redelivery, retries, dead letters."""

from __future__ import annotations

import time

import fakeredis

from trustmesh.worker.queue import GROUP, JobMessage, RedisJobQueue


def test_enqueue_read_ack_round_trip(queue: RedisJobQueue) -> None:
    queue.enqueue("r1", "env-a", "analyze")
    assert queue.stats().waiting == 1

    [message] = queue.read("c1", count=5, block_ms=0)
    assert (message.run_id, message.environment_id, message.kind) == (
        "r1",
        "env-a",
        "analyze",
    )
    assert not message.reclaimed
    stats = queue.stats()
    assert (stats.waiting, stats.in_flight) == (0, 1)

    queue.ack(message.message_id)
    stats = queue.stats()
    assert (stats.waiting, stats.in_flight, stats.delayed, stats.dead) == (0, 0, 0, 0)
    assert queue.read("c1", count=5, block_ms=0) == []


def test_jobs_enqueued_before_any_worker_are_delivered(
    redis_client: fakeredis.FakeRedis,
) -> None:
    # The API may enqueue before the group exists; the group starts at "0".
    redis_client.xadd(
        "test:jobs", {"run_id": "r1", "environment_id": "e", "kind": "graph"}
    )
    queue = RedisJobQueue(redis_client, prefix="test")
    [message] = queue.read("c1", count=1, block_ms=0)
    assert message.run_id == "r1"
    queue.ensure_group()  # idempotent


def test_malformed_entries_are_dropped(
    queue: RedisJobQueue, redis_client: fakeredis.FakeRedis
) -> None:
    queue.ensure_group()
    redis_client.xadd(queue.stream, {"run_id": "r1"})  # no environment or kind
    assert queue.read("c1", count=5, block_ms=0) == []
    assert queue.stats().in_flight == 0
    assert redis_client.xlen(queue.stream) == 0


def test_idle_jobs_are_reclaimed_by_another_consumer(queue: RedisJobQueue) -> None:
    queue.enqueue("r1", "env-a", "analyze")
    queue.read("dead-worker", count=1, block_ms=0)

    assert queue.reclaim("w2", min_idle_ms=60_000, count=5) == []
    time.sleep(0.02)
    [message] = queue.reclaim("w2", min_idle_ms=10, count=5)
    assert message.run_id == "r1" and message.reclaimed


def test_heartbeat_keeps_a_job_from_being_reclaimed(queue: RedisJobQueue) -> None:
    queue.enqueue("r1", "env-a", "analyze")
    [message] = queue.read("w1", count=1, block_ms=0)
    time.sleep(0.05)
    queue.touch("w1", [message.message_id])
    assert queue.reclaim("w2", min_idle_ms=40, count=5) == []


def test_delayed_retries_are_promoted_once_when_due(queue: RedisJobQueue) -> None:
    message = JobMessage("r1", "env-a", "report")
    queue.schedule(message, delay_seconds=100)
    assert queue.stats().delayed == 1
    due_in = queue.next_due_in()
    assert due_in is not None and 90 < due_in <= 100

    assert queue.promote_due() == 0
    later = time.time() + 200
    assert queue.promote_due(now=later) == 1
    assert queue.promote_due(now=later) == 0  # never twice
    assert queue.next_due_in() is None

    [delivered] = queue.read("w1", count=5, block_ms=0)
    assert delivered.fields() == message.fields()


def test_unparseable_delayed_members_are_discarded(
    queue: RedisJobQueue, redis_client: fakeredis.FakeRedis
) -> None:
    redis_client.zadd(queue.delayed_key, {"not json": 0})
    assert queue.promote_due() == 0
    assert queue.stats().delayed == 0


def test_dead_letters_can_be_listed_and_removed(queue: RedisJobQueue) -> None:
    queue.dead_letter(JobMessage("r1", "env-a", "analyze"), "boom " * 500, attempts=3)
    [entry] = queue.dead_letters()
    assert entry["run_id"] == "r1" and entry["attempts"] == "3"
    assert len(entry["reason"]) == 1000  # bounded
    assert queue.stats().dead == 1
    queue.remove_dead(entry["id"])
    assert queue.dead_letters() == []


def test_worker_presence(queue: RedisJobQueue, redis_client: fakeredis.FakeRedis) -> None:
    queue.register_worker("w1", {"name": "w1", "in_flight": 0}, ttl_seconds=30)
    redis_client.set("test:workers:broken", "not json")
    assert [w["name"] for w in queue.live_workers()] == ["w1"]
    assert redis_client.ttl("test:workers:w1") > 0
    queue.unregister_worker("w1")
    assert all(w.get("name") != "w1" for w in queue.live_workers())


def test_parse_rejects_missing_fields() -> None:
    assert JobMessage.parse("1-0", None) is None
    assert (
        JobMessage.parse("1-0", {"run_id": "r", "environment_id": "", "kind": "x"})
        is None
    )
    parsed = JobMessage.parse("1-0", {"run_id": "r", "environment_id": "e", "kind": "k"})
    assert (
        parsed is not None
        and parsed.member() == '{"environment_id":"e","kind":"k","run_id":"r"}'
    )


def test_stats_as_dict_and_ping(queue: RedisJobQueue) -> None:
    assert queue.ping()
    assert set(queue.stats().as_dict()) == {
        "waiting",
        "in_flight",
        "delayed",
        "dead",
        "workers",
    }
    assert GROUP == "workers"
