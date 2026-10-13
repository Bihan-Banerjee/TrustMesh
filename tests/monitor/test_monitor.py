"""Drift detection, notifiers, and the monitor orchestration."""

from __future__ import annotations

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.monitor import (
    ConsoleNotifier,
    DriftAlert,
    WebhookNotifier,
    detect_drift,
    monitor_environment,
)
from trustmesh.remediate.apply import apply_edits
from trustmesh.remediate.model import EditKind, PolicyEdit

ALICE_INLINE = "arn:aws:iam::111122223333:user/alice::self-service-iam"


def _reduced_baseline():  # type: ignore[no-untyped-def]
    # A prior capture without alice's self-attach; the current org re-adds it.
    return apply_edits(
        build_starter_org(),
        [PolicyEdit(EditKind.REMOVE_STATEMENT, ALICE_INLINE, "SelfAttach")],
    )


def test_detect_drift_reports_new_paths() -> None:
    alert = detect_drift(_reduced_baseline(), build_starter_org())
    assert alert.has_new
    # The self-attach path is back.
    assert any("alice" in p.source for p in alert.new_paths)
    assert alert.max_new_severity in {"critical", "high", "medium", "low"}
    assert alert.resolved_path_ids == []


def test_no_drift_when_identical() -> None:
    alert = detect_drift(build_starter_org(), build_starter_org())
    assert not alert.has_new
    assert alert.resolved_path_ids == []


def test_resolved_paths_are_reported() -> None:
    # Baseline is the full org; current removes a statement, so a path resolves.
    alert = detect_drift(build_starter_org(), _reduced_baseline())
    assert not alert.has_new
    assert alert.resolved_path_ids


def test_console_notifier_collects_lines() -> None:
    notifier = ConsoleNotifier()
    monitor_environment(_reduced_baseline(), build_starter_org(), [notifier])
    assert notifier.messages
    assert any("new escalation" in m for m in notifier.messages)


def test_monitor_does_not_notify_without_new_paths() -> None:
    notifier = ConsoleNotifier()
    monitor_environment(build_starter_org(), build_starter_org(), [notifier])
    assert notifier.messages == []


def test_webhook_notifier_posts_json(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    captured: dict[str, object] = {}

    def fake_urlopen(req, timeout=None):  # type: ignore[no-untyped-def]
        captured["url"] = req.full_url
        captured["body"] = req.data
        captured["method"] = req.get_method()

        class _Resp:
            def __enter__(self):  # type: ignore[no-untyped-def]
                return self

            def __exit__(self, *a):  # type: ignore[no-untyped-def]
                return False

            def read(self):  # type: ignore[no-untyped-def]
                return b""

        return _Resp()

    monkeypatch.setattr("trustmesh.monitor.notify.request.urlopen", fake_urlopen)

    alert = DriftAlert(environment_id="e1")
    alert.new_paths = detect_drift(_reduced_baseline(), build_starter_org()).new_paths
    WebhookNotifier("https://hooks.example.com/abc").notify(alert)

    assert captured["url"] == "https://hooks.example.com/abc"
    assert captured["method"] == "POST"
    assert b"new escalation" in captured["body"]  # type: ignore[operator]
