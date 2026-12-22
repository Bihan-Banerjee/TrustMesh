"""Scheduled scans and alert delivery.

Schedules (per tenant, five-field cron in UTC) live in the service database next
to the environments they scan. ``trustmesh schedule serve`` (or ``run-due`` from
cron or a Kubernetes CronJob) claims due schedules atomically, so replicas never
double-run one, scans, and sends new findings to the tenant's integrations
(:mod:`trustmesh.monitor.integrations`), deduplicated per fingerprint.
Integration secrets are encrypted with ``TRUSTMESH_SECRET_KEY``
(:mod:`trustmesh.schedule.secrets`). No cloud credentials are stored: a live
source scans with the scheduler's own role or workload identity, and only when
``TRUSTMESH_SCHEDULE_LIVE_SOURCES=1``.
"""

from __future__ import annotations

from trustmesh.schedule.cron import Cron, CronError, next_run

__all__ = ["Cron", "CronError", "next_run"]
