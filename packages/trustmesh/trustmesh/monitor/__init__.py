"""Continuous monitoring: detect attack-surface drift and raise alerts.

A one-shot analysis is a snapshot in time; monitoring turns TrustMesh into a
watchdog. Given the current environment and the previous one, it computes which
escalation paths newly appeared (and which closed), and pushes an alert to one or
more notifiers when the surface grows. It reuses the same reachability analysis,
so an alert is as trustworthy as a finding.
"""

from __future__ import annotations

from trustmesh.monitor.drift import (
    DriftAlert,
    PathSummary,
    detect_drift,
    monitor_environment,
)
from trustmesh.monitor.notify import ConsoleNotifier, Notifier, WebhookNotifier

__all__ = [
    "ConsoleNotifier",
    "DriftAlert",
    "Notifier",
    "PathSummary",
    "WebhookNotifier",
    "detect_drift",
    "monitor_environment",
]
