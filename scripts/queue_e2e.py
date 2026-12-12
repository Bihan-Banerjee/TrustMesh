"""End-to-end check of the Redis job queue with real processes.

Starts ``trustmesh serve`` (queue backend redis, API key required) and
``trustmesh worker`` processes against a real Redis, then checks:

1. analyze, graph, and report jobs submitted over HTTP complete;
2. readiness reports the queue and the worker exposes Prometheus metrics;
3. a worker killed mid-job has the job taken over by another worker;
4. a worker stops gracefully on SIGTERM (CTRL_BREAK on Windows).

Usage::

    TRUSTMESH_TEST_REDIS_URL=redis://localhost:6379/15 python scripts/queue_e2e.py

It uses a throwaway SQLite database and a unique Redis key prefix, and removes
both afterwards. Exit code 0 means every check passed.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "trustmesh"))

from trustmesh.api.keys import config_entry, generate_key  # noqa: E402
from trustmesh.ingest.scenarios import build_starter_org  # noqa: E402
from trustmesh.worker.queue import RedisJobQueue  # noqa: E402

WINDOWS = os.name == "nt"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _trustmesh() -> list[str]:
    exe = shutil.which("trustmesh")
    return [exe] if exe else [sys.executable, "-m", "trustmesh.cli.main"]


def _start(args: list[str], env: dict[str, str], log: Path) -> subprocess.Popen[bytes]:
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0  # type: ignore[attr-defined]
    handle = log.open("wb")
    return subprocess.Popen(
        _trustmesh() + args,
        env=env,
        stdout=handle,
        stderr=subprocess.STDOUT,
        creationflags=flags,
        cwd=ROOT,
    )


def _wait_for(check: Any, timeout: float, what: str) -> Any:
    deadline = time.time() + timeout
    last: Any = None
    while time.time() < deadline:
        try:
            last = check()
            if last:
                return last
        except (httpx.HTTPError, OSError):
            pass
        time.sleep(0.2)
    raise SystemExit(f"FAIL: timed out waiting for {what} (last: {last!r})")


def _stop_gracefully(proc: subprocess.Popen[bytes]) -> None:
    if WINDOWS:
        proc.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]
    else:
        proc.send_signal(signal.SIGTERM)


def main() -> int:
    logging.getLogger("httpx").setLevel(logging.WARNING)
    redis_url = os.environ.get("TRUSTMESH_TEST_REDIS_URL")
    if not redis_url:
        print("TRUSTMESH_TEST_REDIS_URL is not set; nothing to do")
        return 2

    work = Path(tempfile.mkdtemp(prefix="trustmesh-e2e-"))
    prefix = f"tme2e-{uuid.uuid4().hex[:8]}"
    key = generate_key()
    port = _free_port()
    metrics_port = _free_port()
    env = {
        **os.environ,
        "TRUSTMESH_DATABASE_URL": f"sqlite:///{(work / 'e2e.db').as_posix()}",
        "TRUSTMESH_QUEUE_BACKEND": "redis",
        "TRUSTMESH_REDIS_URL": redis_url,
        "TRUSTMESH_QUEUE_PREFIX": prefix,
        "TRUSTMESH_API_KEYS": config_entry(key, "e2e"),
        "TRUSTMESH_REQUIRE_AUTH": "true",
        "TRUSTMESH_QUEUE_VISIBILITY_TIMEOUT": "5",
        "TRUSTMESH_WORKER_SHUTDOWN_GRACE": "20",
    }
    procs: list[subprocess.Popen[bytes]] = []
    base = f"http://127.0.0.1:{port}"
    headers = {"X-API-Key": key}
    try:
        api = _start(["serve", "--port", str(port)], env, work / "api.log")
        procs.append(api)
        _wait_for(lambda: httpx.get(f"{base}/healthz").status_code == 200, 60, "the API")
        ready = httpx.get(f"{base}/readyz").json()
        assert ready == {"status": "ready", "queue": "redis"}, ready
        print("ok  API ready with the redis queue")

        env_doc = build_starter_org().model_dump(mode="json")
        r = httpx.post(f"{base}/environments", json=env_doc, headers=headers)
        assert r.status_code == 200, r.text

        # 1. Jobs queued before any worker runs are processed once one starts.
        runs = [
            httpx.post(f"{base}/environments/starter-org/analyze", headers=headers),
            httpx.post(
                f"{base}/environments/starter-org/jobs",
                json={"kind": "graph"},
                headers=headers,
            ),
            httpx.post(
                f"{base}/environments/starter-org/jobs",
                json={"kind": "report"},
                headers=headers,
            ),
        ]
        run_ids = [response.json()["run_id"] for response in runs]
        worker = _start(
            ["worker", "--name", "e2e-1", "--metrics-port", str(metrics_port)],
            env,
            work / "worker1.log",
        )
        procs.append(worker)

        def all_done() -> bool:
            states = [
                httpx.get(f"{base}/runs/{rid}", headers=headers).json()["status"]
                for rid in run_ids
            ]
            if "failed" in states:
                raise SystemExit(f"FAIL: a job failed: {states}")
            return all(state == "completed" for state in states)

        _wait_for(all_done, 120, "analyze, graph, and report jobs")
        print("ok  analyze, graph, and report jobs completed through the worker")

        # 2. Worker metrics.
        metrics = _wait_for(
            lambda: httpx.get(f"http://127.0.0.1:{metrics_port}/metrics").text,
            20,
            "worker metrics",
        )
        assert (
            'trustmesh_jobs_total{kind="analyze",outcome="completed"} 1.0' in metrics
        ), metrics
        print("ok  worker metrics exported")

        # 4. Graceful stop.
        _stop_gracefully(worker)
        code = worker.wait(timeout=60)
        assert code == 0, f"worker exit code {code}"
        print(f"ok  worker stopped gracefully (exit {code})")

        # 3. Crash recovery: kill a worker while its job runs; another takes over.
        crash_run = httpx.post(
            f"{base}/environments/starter-org/analyze", headers=headers
        ).json()["run_id"]
        doomed = _start(["worker", "--name", "e2e-doomed"], env, work / "worker2.log")
        procs.append(doomed)
        _wait_for(
            lambda: (
                httpx.get(f"{base}/runs/{crash_run}", headers=headers).json()["status"]
                in ("running", "completed")
            ),
            60,
            "the doomed worker to pick up the job",
        )
        doomed.kill()
        doomed.wait(timeout=30)
        rescuer = _start(["worker", "--name", "e2e-rescuer"], env, work / "worker3.log")
        procs.append(rescuer)
        final = _wait_for(
            lambda: (
                run
                if (run := httpx.get(f"{base}/runs/{crash_run}", headers=headers).json())[
                    "status"
                ]
                == "completed"
                else None
            ),
            90,
            "the rescuer to finish the job",
        )
        print(f"ok  killed worker's job completed (attempts {final['attempts']})")
        _stop_gracefully(rescuer)
        code = rescuer.wait(timeout=60)
        assert code == 0, f"rescuer exit code {code}"
        print("PASS queue end-to-end")
        return 0
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
        queue = RedisJobQueue.from_url(redis_url, prefix)
        for redis_key in queue.client.scan_iter(match=f"{prefix}:*"):
            queue.client.delete(redis_key)
        queue.close()
        if os.environ.get("TRUSTMESH_E2E_KEEP"):
            print(f"logs kept in {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
