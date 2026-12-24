"""Install the Helm chart into a disposable cluster and check it end to end.

``--shape small`` installs the default shape: SQLite on a PVC, with jobs running
inside the API pod. It checks the install and an analyze, graph, and report.

``--shape scaled`` (the default) installs:

- an in-cluster Postgres;
- the bundled Redis;
- two API replicas and two workers;
- network policies.

Then it checks that:

- the init containers migrated the database;
- the API is ready and refuses anonymous calls;
- an authenticated analyze, graph, and report each complete through the worker;
- ``helm upgrade`` keeps the generated Redis password, so the release stays ready;
- (with ``--check-network-policy``) a pod outside the release cannot reach Redis.

Safety: this script installs and deletes things. It only runs against a context
named ``kind-*`` or ``k3d-trustmesh*``, and it needs an explicit
``--kubeconfig`` or ``--context``; it never falls back to the current context.

The image must already be in the cluster (``kind load docker-image``; for k3d with
Docker Desktop's containerd store, ``docker save --platform linux/amd64 IMAGE |
docker exec -i <node> ctr -n k8s.io images import -``).

Usage::

    python scripts/helm_smoke.py --kubeconfig PATH --image IMAGE [--shape small]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "infra" / "helm"
NAMESPACE = "trustmesh-smoke"
RELEASE = "tm"
SAFE_PREFIXES = ("kind-", "k3d-trustmesh")
MIGRATIONS = ROOT / "packages" / "trustmesh" / "trustmesh" / "migrations" / "versions"


def head_revision() -> str:
    """The newest migration's revision id (files are numbered, ``0004_schedules.py``)."""
    return max(p.stem for p in MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.py"))


POSTGRES = """
apiVersion: v1
kind: Secret
metadata: {name: smoke-postgres}
stringData: {POSTGRES_PASSWORD: smoke-only}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres}
spec:
  replicas: 1
  selector: {matchLabels: {app: smoke-postgres}}
  template:
    metadata: {labels: {app: smoke-postgres}}
    spec:
      containers:
        - name: postgres
          image: postgres:16-alpine
          env:
            - {name: POSTGRES_USER, value: trustmesh}
            - {name: POSTGRES_DB, value: trustmesh}
            - name: POSTGRES_PASSWORD
              valueFrom: {secretKeyRef: {name: smoke-postgres, key: POSTGRES_PASSWORD}}
          ports: [{containerPort: 5432}]
          readinessProbe:
            exec: {command: [pg_isready, -U, trustmesh, -d, trustmesh]}
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata: {name: postgres}
spec:
  selector: {app: smoke-postgres}
  ports: [{port: 5432}]
"""


class Cluster:
    def __init__(self, kubeconfig: str | None, context: str | None) -> None:
        # kubectl and helm name the context flag differently.
        self.base: dict[str, list[str]] = {"kubectl": [], "helm": []}
        if kubeconfig:
            for flags in self.base.values():
                flags += ["--kubeconfig", kubeconfig]
        if context:
            self.base["kubectl"] += ["--context", context]
            self.base["helm"] += ["--kube-context", context]

    def run(
        self, tool: str, *args: str, stdin: str | None = None, check: bool = True
    ) -> str:
        cmd = [tool, *self.base[tool], *args]
        result = subprocess.run(
            cmd,
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if check and result.returncode != 0:
            raise SystemExit(
                f"FAIL: {tool} {' '.join(args)} exited {result.returncode}\n"
                f"{result.stdout}\n{result.stderr}"
            )
        return result.stdout

    def kubectl(self, *args: str, **kw: Any) -> str:
        return self.run("kubectl", *args, **kw)

    def helm(self, *args: str, **kw: Any) -> str:
        return self.run("helm", *args, **kw)


def ok(message: str) -> None:
    print(f"ok  {message}", flush=True)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def call(
    base: str, method: str, path: str, key: str | None = None, body: Any = None
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(base + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if key:
        request.add_header("X-API-Key", key)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        return exc.code, None


# The scaled shape: Postgres, the bundled Redis, workers, and network policies.
SCALED = [
    "--set=database.url=postgresql+psycopg://trustmesh:smoke-only@postgres:5432/trustmesh",
    "--set=queue.backend=redis",
    "--set=redis.enabled=true",
    "--set=redis.persistence.enabled=false",
    "--set=api.replicaCount=2",
    "--set=worker.replicaCount=2",
    "--set=networkPolicy.enabled=true",
]


def install(
    cluster: Cluster, image: str, entry: str, shape: list[str], extra: list[str]
) -> None:
    repository, _, tag = image.rpartition(":")
    cluster.helm(
        "upgrade",
        "--install",
        RELEASE,
        str(CHART),
        "-n",
        NAMESPACE,
        "--wait",
        "--timeout=6m",
        f"--set=image.repository={repository}",
        f"--set=image.tag={tag}",
        "--set=image.pullPolicy=Never",
        f"--set=auth.apiKeys[0]={entry}",
        *shape,
        *extra,
    )


def target_context(cluster: Cluster, context: str | None) -> str:
    """The context every command will use.

    ``kubectl config current-context`` ignores ``--context`` and names the
    kubeconfig's default, so an explicit context must be checked itself, or
    ``--context <production>`` would pass whenever the default is disposable.
    """

    if context:
        return context
    return cluster.kubectl("config", "current-context").strip()


def port_forward_command(cluster: Cluster, port: int) -> list[str]:
    return [
        "kubectl",
        *cluster.base["kubectl"],
        "-n",
        NAMESPACE,
        "port-forward",
        f"svc/{RELEASE}-trustmesh",
        f"{port}:8000",
    ]


def exercise(cluster: Cluster, key: str, queue: str) -> None:
    port = free_port()
    forward = subprocess.Popen(
        port_forward_command(cluster, port),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            if forward.poll() is not None:
                error = forward.stderr.read() if forward.stderr else ""
                raise SystemExit(f"FAIL: kubectl port-forward exited: {error.strip()}")
            try:
                if call(base, "GET", "/healthz")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.5)
        status, body = call(base, "GET", "/readyz")
        assert status == 200 and body["queue"] == queue, (status, body)
        assert call(base, "GET", "/environments")[0] == 401
        environment = json.loads(
            (ROOT / "scenarios" / "starter-org" / "environment.json").read_text("utf-8")
        )
        status, body = call(base, "POST", "/environments", key, environment)
        assert status == 200, status
        env_id = body["environment_id"]
        for kind in ("analyze", "graph", "report"):
            status, body = call(
                base, "POST", f"/environments/{env_id}/jobs", key, {"kind": kind}
            )
            assert status in (200, 202), status
            run_id = body["run_id"]
            deadline = time.time() + 120
            while time.time() < deadline:
                run = call(base, "GET", f"/runs/{run_id}", key)[1]
                if run["status"] in {"completed", "failed"}:
                    break
                time.sleep(0.5)
            assert run["status"] == "completed", run
    finally:
        forward.terminate()
        forward.wait(10)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kubeconfig")
    parser.add_argument("--context")
    parser.add_argument("--image", default="trustmesh:local")
    parser.add_argument("--shape", choices=["scaled", "small"], default="scaled")
    parser.add_argument("--check-network-policy", action="store_true")
    parser.add_argument("--keep", action="store_true", help="leave the release installed")
    args = parser.parse_args()
    if not (args.kubeconfig or args.context):
        parser.error("pass --kubeconfig or --context; the current context is never used")

    cluster = Cluster(args.kubeconfig, args.context)
    context = target_context(cluster, args.context)
    if not context.startswith(SAFE_PREFIXES):
        print(f"refusing to run against context {context!r}: not a disposable cluster")
        return 2
    ok(f"target context {context}")

    key = secrets.token_urlsafe(32)
    entry = f"sha256:{hashlib.sha256(key.encode()).hexdigest()}:smoke"
    try:
        # A namespace left by an earlier run may still be terminating.
        cluster.kubectl(
            "delete",
            "namespace",
            NAMESPACE,
            "--ignore-not-found",
            "--wait=true",
            "--timeout=180s",
        )
        cluster.kubectl("create", "namespace", NAMESPACE)
        if args.shape == "small":
            install(cluster, args.image, entry, [], [])
            ok("helm install: SQLite on a PVC, in-process jobs, API ready")
            claim = cluster.kubectl(
                "-n",
                NAMESPACE,
                "get",
                "pvc",
                f"{RELEASE}-trustmesh-data",
                "-o",
                "jsonpath={.status.phase}",
            )
            assert claim == "Bound", claim
            exercise(cluster, key, "inprocess")
            ok("analyze, graph, report completed in-process; data on a bound PVC")
            print("PASS helm chart end-to-end (small)")
            return 0

        cluster.kubectl("-n", NAMESPACE, "apply", "-f", "-", stdin=POSTGRES)
        cluster.kubectl(
            "-n", NAMESPACE, "rollout", "status", "deploy/postgres", "--timeout=180s"
        )

        install(cluster, args.image, entry, SCALED, [])
        ok(
            "helm install: 2 API pods and 2 workers ready (init containers migrated Postgres)"
        )

        logs = cluster.kubectl(
            "-n",
            NAMESPACE,
            "logs",
            "-l",
            "app.kubernetes.io/component=api",
            "-c",
            "migrate",
            "--tail",
            "5",
        )
        assert head_revision() in logs, logs
        ok("migrate init containers ran (one migrated, the rest found nothing to do)")

        exercise(cluster, key, "redis")
        ok(
            "API ready with the Redis queue; anonymous refused; analyze, graph, report completed"
        )

        before = cluster.kubectl(
            "-n",
            NAMESPACE,
            "get",
            "secret",
            f"{RELEASE}-trustmesh",
            "-o",
            "jsonpath={.data.redis-password}",
        )
        install(cluster, args.image, entry, SCALED, ["--set=worker.concurrency=3"])
        after = cluster.kubectl(
            "-n",
            NAMESPACE,
            "get",
            "secret",
            f"{RELEASE}-trustmesh",
            "-o",
            "jsonpath={.data.redis-password}",
        )
        assert before and before == after, "the Redis password changed on upgrade"
        exercise(cluster, key, "redis")
        ok("helm upgrade kept the generated Redis password and the release stayed ready")

        if args.check_network_policy:
            probe = cluster.kubectl(
                "-n",
                NAMESPACE,
                "run",
                "netpol-probe",
                "--rm",
                "-i",
                "--restart=Never",
                "--image=redis:7-alpine",
                "--image-pull-policy=IfNotPresent",
                "--",
                "sh",
                "-c",
                f"timeout 5 redis-cli -h {RELEASE}-trustmesh-redis ping"
                " && echo REACHED || echo BLOCKED",
                check=False,
            )
            assert "BLOCKED" in probe and "REACHED" not in probe, probe
            ok("network policy: a pod outside the release cannot reach Redis")

        print("PASS helm chart end-to-end")
        return 0
    except AssertionError as exc:
        print(f"FAIL: {exc!r}", file=sys.stderr)
        print(cluster.kubectl("-n", NAMESPACE, "get", "pods,events", check=False))
        return 1
    finally:
        if not args.keep:
            cluster.helm("uninstall", RELEASE, "-n", NAMESPACE, "--wait", check=False)
            cluster.kubectl(
                "delete",
                "namespace",
                NAMESPACE,
                "--wait=true",
                "--timeout=180s",
                check=False,
            )


if __name__ == "__main__":
    sys.exit(main())
