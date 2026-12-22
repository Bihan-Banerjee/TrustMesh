"""A small, dependency-free five-field cron parser (UTC).

``minute hour day-of-month month day-of-week``, each field ``*``, a number, a
range ``a-b``, a list ``a,b``, and steps ``*/n`` or ``a-b/n``. Month and weekday
names (``jan``, ``mon``) and the aliases ``@hourly``, ``@daily``, ``@weekly``,
``@monthly`` and ``@yearly`` are accepted. Weekday 0 and 7 are both Sunday. As in
cron, when both day fields are restricted, a day matches if either does.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

ALIASES = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
}
_MONTHS = {
    m: i
    for i, m in enumerate(
        [
            "jan",
            "feb",
            "mar",
            "apr",
            "may",
            "jun",
            "jul",
            "aug",
            "sep",
            "oct",
            "nov",
            "dec",
        ],
        start=1,
    )
}
_DAYS = {d: i for i, d in enumerate(["sun", "mon", "tue", "wed", "thu", "fri", "sat"])}
_BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_NAMES: tuple[dict[str, int], ...] = ({}, {}, {}, _MONTHS, _DAYS)
_FIELDS = ("minute", "hour", "day of month", "month", "day of week")
_LIMIT = timedelta(days=366 * 5)


class CronError(ValueError):
    """An expression that is not valid cron."""


def _value(text: str, index: int) -> int:
    lowered = text.lower()
    names = _NAMES[index]
    if lowered in names:
        return names[lowered]
    if not lowered.isdigit():
        raise CronError(f"{_FIELDS[index]}: {text!r} is not a number")
    return int(lowered)


def _field(text: str, index: int) -> frozenset[int]:
    low, high = _BOUNDS[index]
    values: set[int] = set()
    for part in text.split(","):
        if not part:
            raise CronError(f"{_FIELDS[index]}: empty list item")
        base, _, step_text = part.partition("/")
        step = 1
        if step_text:
            if not step_text.isdigit() or int(step_text) == 0:
                raise CronError(f"{_FIELDS[index]}: bad step {step_text!r}")
            step = int(step_text)
        if base == "*":
            start, end = low, high
        elif "-" in base:
            a, _, b = base.partition("-")
            start, end = _value(a, index), _value(b, index)
        else:
            start = _value(base, index)
            end = high if step_text else start
        if not (low <= start <= high and low <= end <= high) or start > end:
            raise CronError(f"{_FIELDS[index]}: {part!r} is outside {low}-{high}")
        values.update(range(start, end + 1, step))
    if index == 4 and 7 in values:
        values = (values - {7}) | {0}
    return frozenset(values)


@dataclass(frozen=True)
class Cron:
    expression: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]
    days_restricted: bool
    weekdays_restricted: bool

    @classmethod
    def parse(cls, expression: str) -> Cron:
        text = ALIASES.get(expression.strip().lower(), expression.strip())
        parts = text.split()
        if len(parts) != 5:
            raise CronError(
                f"{expression!r}: expected 5 fields (minute hour day month weekday)"
            )
        fields = [_field(part, i) for i, part in enumerate(parts)]
        return cls(
            expression=expression.strip(),
            minutes=fields[0],
            hours=fields[1],
            days=fields[2],
            months=fields[3],
            weekdays=fields[4],
            days_restricted=parts[2] != "*",
            weekdays_restricted=parts[4] != "*",
        )

    def _day_matches(self, moment: datetime) -> bool:
        weekday = (moment.weekday() + 1) % 7  # Python: Monday 0; cron: Sunday 0
        day_ok = moment.day in self.days
        weekday_ok = weekday in self.weekdays
        if self.days_restricted and self.weekdays_restricted:
            return day_ok or weekday_ok
        return day_ok and weekday_ok

    def matches(self, moment: datetime) -> bool:
        return (
            moment.minute in self.minutes
            and moment.hour in self.hours
            and moment.month in self.months
            and self._day_matches(moment)
        )

    def next_after(self, moment: datetime) -> datetime:
        """The first matching minute strictly after ``moment`` (UTC)."""

        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        current = moment.astimezone(UTC).replace(second=0, microsecond=0) + timedelta(
            minutes=1
        )
        end = current + _LIMIT
        while current < end:
            if current.month not in self.months:
                year = current.year + (current.month == 12)
                month = current.month % 12 + 1
                current = current.replace(year=year, month=month, day=1, hour=0, minute=0)
                continue
            if not self._day_matches(current):
                current = (current + timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if current.hour not in self.hours:
                current = (current + timedelta(hours=1)).replace(minute=0)
                continue
            if current.minute not in self.minutes:
                current += timedelta(minutes=1)
                continue
            return current
        raise CronError(f"{self.expression!r} never matches")


def next_run(expression: str, after: datetime) -> datetime:
    return Cron.parse(expression).next_after(after)
