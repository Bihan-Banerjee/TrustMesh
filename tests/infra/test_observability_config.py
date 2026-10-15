"""The Grafana dashboard and Prometheus scrape config stay valid and consistent
with the metrics the service actually exports."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from trustmesh.obs.metrics import render_metrics

ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = ROOT / "infra" / "grafana" / "dashboards" / "trustmesh.json"
PROMETHEUS = ROOT / "infra" / "docker" / "prometheus.yml"


def test_dashboard_references_real_metrics() -> None:
    # Register the metrics (build info is set when the app is built).
    from trustmesh.api import create_app
    from trustmesh.store import Database

    create_app(db=Database(url="sqlite:///:memory:"), synchronous=True)
    exported = render_metrics().decode()

    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    assert dashboard["panels"]
    exprs = " ".join(
        t["expr"] for panel in dashboard["panels"] for t in panel.get("targets", [])
    )
    referenced = set(re.findall(r"trustmesh_[a-z_]+", exprs))
    assert referenced

    for metric in referenced:
        base = re.sub(r"_(bucket|sum|count)$", "", metric)
        assert base in exported, f"dashboard references unknown metric {metric}"


def test_prometheus_scrapes_the_api() -> None:
    config = yaml.safe_load(PROMETHEUS.read_text(encoding="utf-8"))
    jobs = config["scrape_configs"]
    trustmesh_job = next(j for j in jobs if j["job_name"] == "trustmesh")
    assert trustmesh_job["metrics_path"] == "/metrics"
    targets = trustmesh_job["static_configs"][0]["targets"]
    assert any("api" in t for t in targets)
