"""The Helm chart: hardening, probes, shapes, secrets, and refusals.

Renders the chart with ``helm template`` (skipped when helm is not installed) and
checks the manifests. A real-cluster install is covered by scripts/helm_smoke.py.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "infra" / "helm"
CI = CHART / "ci"
HELM = shutil.which("helm")
pytestmark = pytest.mark.skipif(HELM is None, reason="helm is not installed")

KEY = "sha256:" + "a" * 64 + ":ci"


def render(*args: str, values: str | None = None) -> list[dict[str, Any]]:
    assert HELM
    cmd = [HELM, "template", "tm", str(CHART), "--namespace", "ns"]
    if values:
        cmd += ["-f", str(CI / values)]
    result = subprocess.run(
        [*cmd, *args], capture_output=True, text=True, encoding="utf-8", check=False
    )
    if result.returncode != 0:
        raise RenderError(result.stderr)
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


class RenderError(Exception):
    pass


def refused(*args: str, values: str | None = "sqlite-values.yaml") -> str:
    with pytest.raises(RenderError) as info:
        render(*args, values=values)
    return str(info.value)


def by_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [d for d in docs if d["kind"] == kind]


def one(docs: list[dict[str, Any]], kind: str, name: str) -> dict[str, Any]:
    matches = [d for d in by_kind(docs, kind) if d["metadata"]["name"] == name]
    assert len(matches) == 1, f"{kind}/{name}: {len(matches)} found"
    return matches[0]


def pod_specs(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        d["spec"]["template"]["spec"]
        for d in docs
        if d["kind"] in {"Deployment", "StatefulSet"}
    ]


def env_names(container: dict[str, Any]) -> set[str]:
    return {e["name"] for e in container.get("env", [])}


@pytest.fixture(scope="module")
def small() -> list[dict[str, Any]]:
    return render(values="sqlite-values.yaml")


@pytest.fixture(scope="module")
def scaled() -> list[dict[str, Any]]:
    return render(values="scaled-values.yaml")


@pytest.mark.parametrize(
    "values",
    [
        "sqlite-values.yaml",
        "scaled-values.yaml",
        "existing-secrets-values.yaml",
        "legacy-values.yaml",
    ],
)
def test_every_ci_values_file_lints(values: str) -> None:
    assert HELM
    result = subprocess.run(
        [HELM, "lint", str(CHART), "-f", str(CI / values), "--strict"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_small_shape_objects(small: list[dict[str, Any]]) -> None:
    kinds = sorted(d["kind"] for d in small)
    assert kinds == sorted(
        [
            "ConfigMap",
            "Deployment",
            "PersistentVolumeClaim",
            "Secret",
            "Service",
            "ServiceAccount",
        ]
    )
    deploy = one(small, "Deployment", "tm-trustmesh")
    assert deploy["spec"]["strategy"]["type"] == "Recreate"
    config = one(small, "ConfigMap", "tm-trustmesh")["data"]
    assert config["TRUSTMESH_DATABASE_URL"] == "sqlite:////data/trustmesh.db"
    assert config["TRUSTMESH_QUEUE_BACKEND"] == "inprocess"
    assert config["TRUSTMESH_RATE_LIMIT_BACKEND"] == "memory"
    assert config["TRUSTMESH_REQUIRE_AUTH"] == "true"
    pvc = one(small, "PersistentVolumeClaim", "tm-trustmesh-data")
    assert pvc["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"


def test_scaled_shape_objects(scaled: list[dict[str, Any]]) -> None:
    names = {(d["kind"], d["metadata"]["name"]) for d in scaled}
    for expected in [
        ("Deployment", "tm-trustmesh"),
        ("Deployment", "tm-trustmesh-worker"),
        ("Deployment", "tm-trustmesh-scheduler"),
        ("StatefulSet", "tm-trustmesh-redis"),
        ("Service", "tm-trustmesh-redis"),
        ("Service", "tm-trustmesh-worker-metrics"),
        ("Ingress", "tm-trustmesh"),
        ("HorizontalPodAutoscaler", "tm-trustmesh"),
        ("HorizontalPodAutoscaler", "tm-trustmesh-worker"),
        ("PodDisruptionBudget", "tm-trustmesh"),
        ("PodDisruptionBudget", "tm-trustmesh-worker"),
        ("ServiceMonitor", "tm-trustmesh"),
        ("NetworkPolicy", "tm-trustmesh"),
        ("NetworkPolicy", "tm-trustmesh-worker"),
        ("NetworkPolicy", "tm-trustmesh-redis"),
    ]:
        assert expected in names, expected
    assert ("PersistentVolumeClaim", "tm-trustmesh-data") not in names
    api = one(scaled, "Deployment", "tm-trustmesh")
    assert "replicas" not in api["spec"], "the HPA owns the replica count"
    assert "strategy" not in api["spec"], "Postgres allows rolling updates"
    config = one(scaled, "ConfigMap", "tm-trustmesh")["data"]
    assert config["TRUSTMESH_RATE_LIMIT_BACKEND"] == "redis"
    assert "TRUSTMESH_DATABASE_URL" not in config, "the URL lives in the Secret"


def test_every_pod_is_hardened(
    small: list[dict[str, Any]], scaled: list[dict[str, Any]]
) -> None:
    for spec in pod_specs(small) + pod_specs(scaled):
        assert spec["automountServiceAccountToken"] is False
        pod = spec["securityContext"]
        assert pod["runAsNonRoot"] is True
        assert pod["seccompProfile"]["type"] == "RuntimeDefault"
        for container in spec["containers"] + spec.get("initContainers", []):
            ctx = container["securityContext"]
            assert ctx["allowPrivilegeEscalation"] is False, container["name"]
            assert ctx["readOnlyRootFilesystem"] is True, container["name"]
            assert ctx["capabilities"]["drop"] == ["ALL"], container["name"]
            assert container.get("resources", {}).get("limits"), container["name"]


def test_api_probes_and_migrations(small: list[dict[str, Any]]) -> None:
    spec = one(small, "Deployment", "tm-trustmesh")["spec"]["template"]["spec"]
    api = spec["containers"][0]
    assert api["readinessProbe"]["httpGet"]["path"] == "/readyz"
    assert api["livenessProbe"]["httpGet"]["path"] == "/healthz"
    assert api["startupProbe"]["httpGet"]["path"] == "/healthz"
    assert "--proxy-headers" not in api["command"]
    (init,) = spec["initContainers"]
    assert init["command"] == ["trustmesh", "db", "upgrade"]
    mounts = {m["mountPath"] for m in api["volumeMounts"]}
    assert mounts == {"/tmp", "/data"}


def test_worker_shutdown_and_probe(scaled: list[dict[str, Any]]) -> None:
    deploy = one(scaled, "Deployment", "tm-trustmesh-worker")
    spec = deploy["spec"]["template"]["spec"]
    config = one(scaled, "ConfigMap", "tm-trustmesh")["data"]
    assert spec["terminationGracePeriodSeconds"] > int(
        config["TRUSTMESH_WORKER_SHUTDOWN_GRACE"]
    )
    worker = spec["containers"][0]
    assert worker["command"][:2] == ["trustmesh", "worker"]
    assert worker["livenessProbe"]["httpGet"]["port"] == "metrics"
    assert spec["initContainers"][0]["command"] == ["trustmesh", "db", "upgrade"]


def test_forwarded_ips_enable_proxy_headers(scaled: list[dict[str, Any]]) -> None:
    api = one(scaled, "Deployment", "tm-trustmesh")["spec"]["template"]["spec"]
    command = api["containers"][0]["command"]
    assert command[command.index("--forwarded-allow-ips") + 1] == "10.0.0.0/8"
    assert "--proxy-headers" in command


def test_secrets_hold_credentials_and_pods_reference_them(
    scaled: list[dict[str, Any]],
) -> None:
    secret = one(scaled, "Secret", "tm-trustmesh")["stringData"]
    assert secret["TRUSTMESH_API_KEYS"].count("sha256:") == 2
    assert secret["TRUSTMESH_DATABASE_URL"].startswith("postgresql+psycopg://")
    password = secret["redis-password"]
    assert secret["TRUSTMESH_REDIS_URL"] == (
        f"redis://:{password}@tm-trustmesh-redis:6379/0"
    )
    api = one(scaled, "Deployment", "tm-trustmesh")["spec"]["template"]["spec"]
    container = api["containers"][0]
    assert env_names(container) >= {
        "TRUSTMESH_API_KEYS",
        "TRUSTMESH_DATABASE_URL",
        "TRUSTMESH_REDIS_URL",
    }
    for entry in container["env"]:
        assert "value" not in entry, f"{entry['name']} must come from a Secret"


def test_generated_redis_password_is_random_and_long() -> None:
    first = render("--set", "redis.password=", values="scaled-values.yaml")
    second = render("--set", "redis.password=", values="scaled-values.yaml")
    a = one(first, "Secret", "tm-trustmesh")["stringData"]["redis-password"]
    b = one(second, "Secret", "tm-trustmesh")["stringData"]["redis-password"]
    assert len(a) == 32 and a != b


def test_existing_secrets_are_used_and_no_chart_secret_is_made() -> None:
    docs = render(values="existing-secrets-values.yaml")
    assert not by_kind(docs, "Secret")
    refs = {}
    for spec in pod_specs(docs):
        for entry in spec["containers"][0]["env"]:
            ref = entry["valueFrom"]["secretKeyRef"]
            refs[entry["name"]] = (ref["name"], ref["key"])
    assert refs == {
        "TRUSTMESH_API_KEYS": ("trustmesh-api-keys", "TRUSTMESH_API_KEYS"),
        "TRUSTMESH_DATABASE_URL": ("trustmesh-database", "TRUSTMESH_DATABASE_URL"),
        "TRUSTMESH_REDIS_URL": ("trustmesh-redis", "TRUSTMESH_REDIS_URL"),
    }
    image = pod_specs(docs)[0]["containers"][0]["image"]
    assert image.endswith("@sha256:" + "0" * 64)


def test_image_tag_defaults_to_app_version(small: list[dict[str, Any]]) -> None:
    chart = yaml.safe_load((CHART / "Chart.yaml").read_text(encoding="utf-8"))
    image = pod_specs(small)[0]["containers"][0]["image"]
    assert image == f"ghcr.io/bihan-banerjee/trustmesh:{chart['appVersion']}"


def test_web_console_is_opt_in(small: list[dict[str, Any]]) -> None:
    assert one(small, "ConfigMap", "tm-trustmesh")["data"]["TRUSTMESH_UI"] == "false"
    enabled = render("--set", "api.ui.enabled=true", values="sqlite-values.yaml")
    assert one(enabled, "ConfigMap", "tm-trustmesh")["data"]["TRUSTMESH_UI"] == "true"
    # Helm versions word this differently ("additional property port is not
    # allowed" or "additional properties 'port' not allowed").
    error = refused("--set", "api.ui.port=1").lower()
    assert "port" in error and "not allowed" in error, error


def test_config_or_secret_change_rolls_the_pods() -> None:
    base = render(values="sqlite-values.yaml")
    changed = render("--set", "jobs.timeout=901", values="sqlite-values.yaml")

    def checksum(docs: list[dict[str, Any]]) -> str:
        deploy = one(docs, "Deployment", "tm-trustmesh")
        return str(
            deploy["spec"]["template"]["metadata"]["annotations"]["checksum/config"]
        )

    assert checksum(base) != checksum(changed)


def test_legacy_values_still_work() -> None:
    docs = render(values="legacy-values.yaml")
    service = one(docs, "Service", "tm-trustmesh")
    assert service["spec"]["type"] == "NodePort"
    assert service["spec"]["ports"][0]["port"] == 8080
    api = one(docs, "Deployment", "tm-trustmesh")
    container = api["spec"]["template"]["spec"]["containers"][0]
    assert container["resources"]["requests"]["cpu"] == "100m"


def test_legacy_postgres_url_becomes_the_database_url() -> None:
    url = "postgresql+psycopg://u:p@db:5432/tm"
    docs = render(
        "--set", f"env.TRUSTMESH_DATABASE_URL={url}", values="sqlite-values.yaml"
    )
    assert (
        one(docs, "Secret", "tm-trustmesh")["stringData"]["TRUSTMESH_DATABASE_URL"] == url
    )
    assert not by_kind(docs, "PersistentVolumeClaim")


@pytest.mark.parametrize(
    ("args", "values", "message"),
    [
        ((), None, "no API keys are configured"),
        (("--set", "api.replicaCount=2"), "sqlite-values.yaml", "single API replica"),
        (
            ("--set", "api.autoscaling.enabled=true"),
            "sqlite-values.yaml",
            "single API replica",
        ),
        (
            ("--set", "queue.backend=redis", "--set", "redis.enabled=true"),
            "sqlite-values.yaml",
            "cannot share a SQLite file",
        ),
        (
            ("--set", "database.url=postgresql://x", "--set", "queue.backend=redis"),
            "sqlite-values.yaml",
            "needs Redis",
        ),
        (
            ("--set", "redis.enabled=true", "--set", "queue.redisUrl=redis://r:6379"),
            "sqlite-values.yaml",
            "not both",
        ),
        (("--set", "auth.apiKeys[0]=hunter2:ci"), "sqlite-values.yaml", "must be hashed"),
        (
            ("--set", "jobs.staleAfter=600"),
            "sqlite-values.yaml",
            "greater than jobs.timeout",
        ),
        (
            ("--set", "worker.terminationGracePeriodSeconds=20"),
            "scaled-values.yaml",
            "must exceed worker.shutdownGrace",
        ),
        (
            ("--set", "scheduler.enabled=true"),
            "sqlite-values.yaml",
            "needs an external database",
        ),
        (
            ("--set", "scheduler.enabled=true", "--set", "secrets.existingSecret="),
            "scaled-values.yaml",
            "needs secrets.existingSecret",
        ),
        (("--set", "queue.bakend=redis"), "sqlite-values.yaml", "schema"),
        (("--set", "queue.backend=kafka"), "sqlite-values.yaml", "schema"),
        (("--set", "config.LOG_LEVEL=debug"), "sqlite-values.yaml", "schema"),
    ],
)
def test_unworkable_values_are_refused(
    args: tuple[str, ...], values: str | None, message: str
) -> None:
    assert message in refused(*args, values=values)


def test_scheduler_runs_serve_with_the_secret_key(scaled: list[dict[str, Any]]) -> None:
    scheduler = one(scaled, "Deployment", "tm-trustmesh-scheduler")
    assert scheduler["spec"]["replicas"] == 2
    (container,) = scheduler["spec"]["template"]["spec"]["containers"]
    assert container["command"][:3] == ["trustmesh", "schedule", "serve"]
    key = next(e for e in container["env"] if e["name"] == "TRUSTMESH_SECRET_KEY")
    assert key["valueFrom"]["secretKeyRef"] == {
        "name": "trustmesh-secret-key",
        "key": "TRUSTMESH_SECRET_KEY",
    }
    config = one(scaled, "ConfigMap", "tm-trustmesh")["data"]
    assert config["TRUSTMESH_SCHEDULE_LIVE_SOURCES"] == "1"
    secret = one(scaled, "Secret", "tm-trustmesh")
    assert "TRUSTMESH_SECRET_KEY" not in secret.get("stringData", {}) | secret.get(
        "data", {}
    )


def test_scheduler_is_off_by_default(small: list[dict[str, Any]]) -> None:
    names = {d["metadata"]["name"] for d in small}
    assert "tm-trustmesh-scheduler" not in names
    config = one(small, "ConfigMap", "tm-trustmesh")["data"]
    assert "TRUSTMESH_SCHEDULE_LIVE_SOURCES" not in config


def test_values_schema_is_valid_json() -> None:
    schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False


def test_secret_values_are_not_base64_mangled(scaled: list[dict[str, Any]]) -> None:
    """stringData keeps values readable in the manifest; Kubernetes encodes them."""

    secret = one(scaled, "Secret", "tm-trustmesh")
    assert "data" not in secret
