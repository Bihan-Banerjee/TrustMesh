"""Less common paths through the schedule store and the schedule CLI."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from tests.schedule.test_runner import KEY, SLACK, STARTER, T0, _quiet
from trustmesh.cli import schedule as schedule_cli
from trustmesh.schedule import runner, store
from trustmesh.schedule.secrets import SecretBox, generate_key
from trustmesh.store.db import Database
from trustmesh.store.repo import save_environment


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(url=f"sqlite:///{tmp_path / 'edges.db'}")


def _cli(db: Database, *args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    from trustmesh.cli.main import app

    result = CliRunner().invoke(
        app,
        [*args, "--db", db.url],
        env={"COLUMNS": "250", "NO_COLOR": "1", **(env or {})},
    )
    return result.exit_code, result.output


def _schedule(db: Database, **kwargs: Any) -> dict[str, Any]:
    save_environment(db, _quiet(STARTER), "default")
    return store.create_schedule(
        db,
        tenant="default",
        environment_id=STARTER.environment_id,
        cron="@hourly",
        now=T0,
        **kwargs,
    )


def test_renaming_and_missing_rows(db: Database) -> None:
    schedule = _schedule(db)
    renamed = store.update_schedule(db, schedule["id"], "default", name="nightly")
    assert renamed is not None and renamed["name"] == "nightly"
    store.record_run(db, "no-such-schedule", now=T0, status="ok")
    store.record_delivery(db, "no-such-integration", T0, None)


def test_a_claim_lost_to_another_scheduler(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlalchemy

    _schedule(db)
    real_update = store.update
    monkeypatch.setattr(
        store, "update", lambda table: real_update(table).where(sqlalchemy.false())
    )
    assert store.claim_due(db, datetime(2027, 1, 1, tzinfo=UTC)) == []


def test_results_print_deliveries_and_errors(capsys: pytest.CaptureFixture[str]) -> None:
    data = {
        "status": "alerted",
        "schedule_id": "s1",
        "baseline": False,
        "new": 2,
        "resolved": 0,
        "total": 5,
        "deliveries": [
            {
                "kind": "slack",
                "integration_id": "i1",
                "sent": 2,
                "skipped": 0,
                "error": None,
            },
            {
                "kind": "jira",
                "integration_id": "i2",
                "sent": 0,
                "skipped": 0,
                "error": "HTTP 503",
            },
        ],
    }
    schedule_cli._print_result(SimpleNamespace(to_dict=lambda: data))
    out = capsys.readouterr().out
    assert "slack i1: sent 2, skipped 0" in out
    assert "HTTP 503" in out


def test_list_shows_the_last_summary_and_run_due_prints_results(db: Database) -> None:
    schedule = _schedule(db)
    code, out = _cli(db, "schedule", "run-due", env={"TRUSTMESH_SECRET_KEY": KEY})
    assert code == 0 and f"{schedule['id']}:" in out and "1 schedule(s) run." in out
    code, out = _cli(db, "schedule", "list")
    assert code == 0 and "paths, 0 new)" in out


def test_serve_reports_each_batch_and_installs_stop_handlers(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    import signal

    installed: list[Any] = []
    monkeypatch.setattr(signal, "signal", lambda sig, handler: installed.append(sig))
    result = SimpleNamespace(
        to_dict=lambda: {"status": "error", "schedule_id": "s9", "error": "env missing"}
    )

    def serve(database: Database, *, interval: float, stop: Any, on_results: Any) -> None:
        on_results([result])

    monkeypatch.setattr(runner, "serve", serve)
    code, out = _cli(db, "schedule", "serve", "--interval", "5")
    assert code == 0, out
    assert "checking every 5s" in out and "s9: error: env missing" in out
    assert signal.SIGINT in installed


def test_setting_pairs_are_validated() -> None:
    assert schedule_cli._settings(["project=SEC"], []) == {"project": "SEC"}
    with pytest.raises(typer.BadParameter, match="KEY=VALUE"):
        schedule_cli._settings(["=x"], [])


def test_rotating_with_a_key_that_cannot_decrypt(db: Database) -> None:
    store.create_integration(
        db, SecretBox([KEY]), tenant="default", kind="slack", name="sec", config=SLACK
    )
    code, out = _cli(
        db, "integrations", "rotate", env={"TRUSTMESH_SECRET_KEY": generate_key()}
    )
    assert code == 2 and "does not decrypt" in out
