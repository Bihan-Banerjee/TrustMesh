"""Bring up the compose stack and check it end to end.

Checks, against real containers:

- the migrate service upgrades Postgres and exits 0;
- the API is healthy, ready (database and Redis queue), and refuses anonymous calls;
- the API serves the bundled web console at /ui/, pointed at itself;
- an authenticated client stores an environment and runs analyze, graph, and
  report jobs, which the worker completes;
- the containers run as UID 10001 on a read-only root filesystem;
- the worker exports metrics and stops gracefully (exit 0) on SIGTERM.

Usage (from the repository root): ``python scripts/compose_smoke.py [--no-build]``.
Set ``TRUSTMESH_SMOKE_KEEP=1`` to leave the stack running afterwards. Uses only
the standard library, so it runs before the package is installed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "infra" / "docker" / "docker-compose.yml"
PROJECT = "trustmesh-smoke"
PORT = os.environ.get("TRUSTMESH_PORT", "18000")
BASE = f"http://127.0.0.1:{PORT}"


def compose(*args: str, env: dict[str, str], check: bool = True) -> str:
    cmd = ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), *args]
    result = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and result.returncode != 0:
        raise SystemExit(
            f"FAIL: {' '.join(args)} exited {result.returncode}\n"
            f"{result.stdout}\n{result.stderr}"
        )
    return result.stdout


def call(
    method: str, path: str, key: str | None = None, body: Any = None
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(BASE + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if key:
        request.add_header("X-API-Key", key)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw.decode("utf-8", "replace")


def ok(message: str) -> None:
    print(f"ok  {message}", flush=True)


def wait_for_run(run_id: str, key: str, timeout: float = 120) -> dict[str, Any]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, run = call("GET", f"/runs/{run_id}", key)
        assert status == 200, (status, run)
        if run["status"] in {"completed", "failed"}:
            return dict(run)
        time.sleep(0.5)
    raise SystemExit(f"FAIL: run {run_id} did not finish in {timeout}s")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-build", action="store_true", help="use the built image")
    args = parser.parse_args()

    key = secrets.token_urlsafe(32)
    entry = f"sha256:{hashlib.sha256(key.encode()).hexdigest()}:smoke"
    env = {
        **os.environ,
        "TRUSTMESH_API_KEYS": entry,
        "TRUSTMESH_PORT": PORT,
        "POSTGRES_PORT": os.environ.get("POSTGRES_PORT", "15432"),
    }
    services = ["postgres", "redis", "migrate", "api", "worker"]
    up = ["up", "-d", "--wait", "--wait-timeout", "240"]
    if not args.no_build:
        up.append("--build")
    try:
        compose(*up, *services, env=env)
        ok("stack up: postgres, redis, migrate, api, worker")

        migrate = compose("ps", "-a", "--format", "json", "migrate", env=env)
        state = json.loads(migrate.splitlines()[0])
        assert state["ExitCode"] == 0, state
        ok("migrate upgraded the database and exited 0")

        status, body = call("GET", "/readyz")
        assert status == 200 and body["queue"] == "redis", (status, body)
        ok("API ready (database and Redis queue)")

        status, _ = call("GET", "/environments")
        assert status == 401, status
        ok("anonymous request refused (401)")

        with urllib.request.urlopen(BASE + "/ui/", timeout=30) as response:
            html = response.read().decode("utf-8")
            csp = response.headers.get("Content-Security-Policy", "")
        assert 'name="trustmesh-api"' in html, html[:300]
        assert "connect-src 'self'" in csp, csp
        ok("web console served at /ui/ under a strict CSP")

        scenario = ROOT / "scenarios" / "starter-org" / "environment.json"
        environment = json.loads(scenario.read_text(encoding="utf-8"))
        status, body = call("POST", "/environments", key, environment)
        assert status in (200, 201), (status, body)
        env_id = body["environment_id"]

        status, body = call("POST", f"/environments/{env_id}/analyze", key)
        assert status in (200, 202), (status, body)
        run = wait_for_run(body["run_id"], key)
        assert run["status"] == "completed" and run["attempts"] == 1, run
        findings = run["findings"]["findings"]
        assert findings, "analysis found nothing"
        for kind in ("graph", "report"):
            status, body = call(
                "POST", f"/environments/{env_id}/jobs", key, {"kind": kind}
            )
            assert status in (200, 202), (status, body)
            assert wait_for_run(body["run_id"], key)["status"] == "completed"
        ok(f"worker completed analyze ({len(findings)} findings), graph, and report")

        for service in ("api", "worker"):
            uid = compose("exec", "-T", service, "id", "-u", env=env).strip()
            assert uid == "10001", (service, uid)
            touched = subprocess.run(
                [
                    "docker",
                    "compose",
                    "-p",
                    PROJECT,
                    "-f",
                    str(COMPOSE),
                    "exec",
                    "-T",
                    service,
                    "touch",
                    "/usr/local/lib/probe",
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            assert touched.returncode != 0, f"{service} root filesystem is writable"
        ok("api and worker run as UID 10001 on a read-only root filesystem")

        metrics = compose(
            "exec",
            "-T",
            "worker",
            "python",
            "-c",
            "import urllib.request;"
            "print(urllib.request.urlopen('http://127.0.0.1:9100/metrics').read().decode())",
            env=env,
        )
        assert 'trustmesh_jobs_total{kind="analyze",outcome="completed"}' in metrics
        ok("worker metrics exported")

        compose("stop", "-t", "40", "worker", env=env)
        worker = json.loads(
            compose("ps", "-a", "--format", "json", "worker", env=env).splitlines()[0]
        )
        assert worker["ExitCode"] == 0, worker
        ok("worker stopped gracefully on SIGTERM (exit 0)")
        print("PASS compose stack end-to-end")
        return 0
    except (AssertionError, KeyError) as exc:
        print(f"FAIL: {exc!r}", file=sys.stderr)
        print(compose("logs", "--no-color", "--tail", "80", env=env, check=False))
        return 1
    finally:
        if not os.environ.get("TRUSTMESH_SMOKE_KEEP"):
            compose("down", "-v", "--remove-orphans", env=env, check=False)


if __name__ == "__main__":
    sys.exit(main())
