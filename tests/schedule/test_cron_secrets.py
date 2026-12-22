"""The cron parser and the Fernet secret box."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from trustmesh.schedule.cron import Cron, CronError, next_run
from trustmesh.schedule.secrets import SecretBox, SecretKeyError, generate_key

T0 = datetime(2026, 12, 22, 10, 7, 30, tzinfo=UTC)  # a Tuesday


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("* * * * *", datetime(2026, 12, 22, 10, 8, tzinfo=UTC)),
        ("*/15 * * * *", datetime(2026, 12, 22, 10, 15, tzinfo=UTC)),
        ("0 * * * *", datetime(2026, 12, 22, 11, 0, tzinfo=UTC)),
        ("@hourly", datetime(2026, 12, 22, 11, 0, tzinfo=UTC)),
        ("@daily", datetime(2026, 12, 23, 0, 0, tzinfo=UTC)),
        ("30 9 * * *", datetime(2026, 12, 23, 9, 30, tzinfo=UTC)),
        ("0 9 * * mon-fri", datetime(2026, 12, 23, 9, 0, tzinfo=UTC)),
        ("0 0 * * sun", datetime(2026, 12, 27, 0, 0, tzinfo=UTC)),
        ("0 0 * * 7", datetime(2026, 12, 27, 0, 0, tzinfo=UTC)),
        ("@monthly", datetime(2027, 1, 1, 0, 0, tzinfo=UTC)),
        ("0 0 1 jan *", datetime(2027, 1, 1, 0, 0, tzinfo=UTC)),
        ("0 12 29 2 *", datetime(2028, 2, 29, 12, 0, tzinfo=UTC)),
        ("0 8-10/2 * * *", datetime(2026, 12, 23, 8, 0, tzinfo=UTC)),
        ("5,10 10 * * *", datetime(2026, 12, 22, 10, 10, tzinfo=UTC)),
        ("10/20 * * * *", datetime(2026, 12, 22, 10, 10, tzinfo=UTC)),
        # Both day fields restricted: either matches (the 1st, or any Friday).
        ("0 0 1 * fri", datetime(2026, 12, 25, 0, 0, tzinfo=UTC)),
    ],
)
def test_next_run(expression: str, expected: datetime) -> None:
    assert next_run(expression, T0) == expected


def test_naive_times_are_utc_and_matches() -> None:
    cron = Cron.parse("0 0 * * *")
    assert cron.next_after(datetime(2026, 12, 22, 23, 59)) == datetime(
        2026, 12, 23, tzinfo=UTC
    )
    assert cron.matches(datetime(2026, 12, 23, tzinfo=UTC))
    assert not cron.matches(datetime(2026, 12, 23, 0, 1, tzinfo=UTC))


@pytest.mark.parametrize(
    ("expression", "message"),
    [
        ("* * * *", "expected 5 fields"),
        ("60 * * * *", "outside 0-59"),
        ("* 24 * * *", "outside 0-23"),
        ("* * 0 * *", "outside 1-31"),
        ("* * * 13 *", "outside 1-12"),
        ("x * * * *", "not a number"),
        ("*/0 * * * *", "bad step"),
        ("5-1 * * * *", "outside"),
        ("1,,2 * * * *", "empty list item"),
        ("0 0 30 2 *", "never matches"),
    ],
)
def test_bad_expressions(expression: str, message: str) -> None:
    with pytest.raises(CronError, match=message):
        Cron.parse(expression).next_after(T0)


def test_secret_box_round_trip_and_rotation() -> None:
    old, new = generate_key(), generate_key()
    token = SecretBox([old]).encrypt({"webhook_url": "https://hooks.example/x"})
    assert "hooks.example" not in token
    both = SecretBox([new, old])
    assert both.decrypt(token) == {"webhook_url": "https://hooks.example/x"}
    rotated = both.rotate(token)
    assert SecretBox([new]).decrypt(rotated) == {"webhook_url": "https://hooks.example/x"}
    with pytest.raises(SecretKeyError, match="does not decrypt"):
        SecretBox([new]).decrypt(token)
    with pytest.raises(SecretKeyError, match="does not decrypt"):
        SecretBox([generate_key()]).rotate(token)


def test_secret_box_configuration_errors() -> None:
    with pytest.raises(SecretKeyError, match="no secret key"):
        SecretBox.from_env({})
    with pytest.raises(SecretKeyError, match="malformed"):
        SecretBox.from_env({"TRUSTMESH_SECRET_KEY": "not-a-key"})
    key = generate_key()
    box = SecretBox.from_env({"TRUSTMESH_SECRET_KEY": f" {key} , "})
    assert box.decrypt(box.encrypt({"a": "b"})) == {"a": "b"}
    from cryptography.fernet import Fernet

    not_a_dict = Fernet(key.encode()).encrypt(b"[1]").decode()
    with pytest.raises(SecretKeyError, match="not a JSON object"):
        box.decrypt(not_a_dict)
