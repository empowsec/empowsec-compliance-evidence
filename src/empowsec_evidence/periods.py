"""Evidence periods: ``2026-Q4``, ``2026-11``, ``2026``, ``2026-11-01..2026-11-30`` and relative names.

All periods are calendar days in UTC, the time zone of the empowsec API. A period's end is inclusive:
``2026-11`` runs from 2026-11-01T00:00:00Z to 2026-11-30T23:59:59Z.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

__all__ = ["MAX_PERIOD_DAYS", "Period", "PeriodError", "Window", "api_datetime", "parse_period"]

MAX_PERIOD_DAYS = 366
"""The governance report accepts at most 366 days; longer periods are refused up front."""

_UTC = dt.timezone.utc
_QUARTER = re.compile(r"^(\d{4})-[Qq]([1-4])$")
_MONTH = re.compile(r"^(\d{4})-(\d{2})$")
_YEAR = re.compile(r"^(\d{4})$")
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_RELATIVE = ("last-month", "last-quarter", "last-year", "this-month", "this-quarter", "this-year")


class PeriodError(ValueError):
    """The period text cannot be used."""


def api_datetime(moment: dt.datetime) -> str:
    """An explicit UTC moment for the API, to the second: ``2026-11-30T23:59:59+00:00``.

    The governance evidence and export endpoints compare ``to`` with the event time. A date alone is
    read as 00:00 UTC today (and may later mean the end of that day); an explicit moment means the same
    under both readings.
    """
    if moment.tzinfo is None:
        raise ValueError("api_datetime() needs a time-zone-aware datetime")
    return moment.astimezone(_UTC).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class Window:
    """The part of a period that has already happened when the evidence is collected."""

    start: dt.date
    end: dt.date
    """Last day with data (inclusive): the period's end, or today for a period that is not over."""
    start_at: dt.datetime
    end_at: dt.datetime
    """Last moment with data: 23:59:59 UTC of the period's last day, or the collection time."""
    complete: bool
    """False when the period was not over at collection time."""


@dataclass(frozen=True)
class Period:
    label: str
    """As typed or normalised: ``2026-Q4``, ``2026-11``, ``2026``, ``2026-11-01..2026-11-30``."""
    start: dt.date
    end: dt.date
    """Inclusive."""

    @property
    def slug(self) -> str:
        """A folder-safe name: the label with ``..`` replaced by ``_to_``."""
        return self.label.replace("..", "_to_")

    @property
    def days(self) -> int:
        return (self.end - self.start).days + 1

    @property
    def start_at(self) -> dt.datetime:
        return dt.datetime.combine(self.start, dt.time(0, 0, 0), tzinfo=_UTC)

    @property
    def end_at(self) -> dt.datetime:
        """The last second of the period in UTC."""
        return dt.datetime.combine(self.end, dt.time(23, 59, 59), tzinfo=_UTC)

    def window(self, now: dt.datetime) -> Window:
        """The collected part of the period at ``now`` (UTC)."""
        now = now.astimezone(_UTC).replace(microsecond=0)
        if self.start_at > now:
            raise PeriodError(f"The period {self.label} has not started yet.")
        if self.end_at <= now:
            return Window(self.start, self.end, self.start_at, self.end_at, complete=True)
        return Window(self.start, now.date(), self.start_at, now, complete=False)


def _quarter(year: int, quarter: int) -> tuple[dt.date, dt.date]:
    first_month = 3 * (quarter - 1) + 1
    return dt.date(year, first_month, 1), _month_end(year, first_month + 2)


def _month_end(year: int, month: int) -> dt.date:
    following = dt.date(year + 1, 1, 1) if month == 12 else dt.date(year, month + 1, 1)
    return following - dt.timedelta(days=1)


def _date(text: str) -> dt.date:
    if not _DAY.match(text):
        raise PeriodError(f"{text!r} is not a date in YYYY-MM-DD format.")
    try:
        return dt.date.fromisoformat(text)
    except ValueError as exc:
        raise PeriodError(f"{text!r} is not a valid date.") from exc


def _relative(name: str, today: dt.date) -> Period:
    quarter = (today.month - 1) // 3 + 1
    if name == "this-month":
        return parse_period(f"{today.year}-{today.month:02d}", today=today)
    if name == "this-quarter":
        return parse_period(f"{today.year}-Q{quarter}", today=today)
    if name == "this-year":
        return parse_period(f"{today.year}", today=today)
    if name == "last-month":
        previous = today.replace(day=1) - dt.timedelta(days=1)
        return parse_period(f"{previous.year}-{previous.month:02d}", today=today)
    if name == "last-quarter":
        year, quarter = (today.year - 1, 4) if quarter == 1 else (today.year, quarter - 1)
        return parse_period(f"{year}-Q{quarter}", today=today)
    return parse_period(f"{today.year - 1}", today=today)


def parse_period(text: str, *, today: dt.date | None = None) -> Period:
    """Parse a period.

    Accepted: ``YYYY-Qn``, ``YYYY-MM``, ``YYYY``, ``YYYY-MM-DD`` (one day), ``YYYY-MM-DD..YYYY-MM-DD``
    and ``last-month``, ``last-quarter``, ``last-year``, ``this-month``, ``this-quarter``, ``this-year``
    (relative to ``today`` in UTC, for scheduled runs).
    """
    text = text.strip()
    today = today or dt.datetime.now(_UTC).date()
    if text.lower() in _RELATIVE:
        return _relative(text.lower(), today)

    if match := _QUARTER.match(text):
        year, quarter = int(match.group(1)), int(match.group(2))
        start, end = _quarter(year, quarter)
        label = f"{year}-Q{quarter}"
    elif match := _MONTH.match(text):
        year, month = int(match.group(1)), int(match.group(2))
        if not 1 <= month <= 12:
            raise PeriodError(f"{text!r}: the month must be 01 to 12.")
        start, end, label = dt.date(year, month, 1), _month_end(year, month), f"{year}-{month:02d}"
    elif match := _YEAR.match(text):
        year = int(match.group(1))
        start, end, label = dt.date(year, 1, 1), dt.date(year, 12, 31), f"{year}"
    elif ".." in text:
        first, _, last = text.partition("..")
        start, end = _date(first.strip()), _date(last.strip())
        label = f"{start.isoformat()}..{end.isoformat()}"
    elif _DAY.match(text):
        start = end = _date(text)
        label = start.isoformat()
    else:
        raise PeriodError(
            f"Unknown period {text!r}. Use 2026-Q4, 2026-11, 2026, 2026-11-01..2026-11-30, last-month or last-quarter."
        )

    if start.year < 2000:
        raise PeriodError(f"{text!r}: the year must be 2000 or later.")
    if end < start:
        raise PeriodError(f"{text!r}: the end is before the start.")
    period = Period(label, start, end)
    if period.days > MAX_PERIOD_DAYS:
        raise PeriodError(f"{text!r} covers {period.days} days; at most {MAX_PERIOD_DAYS} days per run.")
    if start > today:
        raise PeriodError(f"The period {label} has not started yet.")
    return period
