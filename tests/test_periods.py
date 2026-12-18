"""Period parsing and the explicit UTC moments sent to the API."""

from __future__ import annotations

import datetime as dt

import pytest

from empowsec_evidence.periods import Period, PeriodError, api_datetime, parse_period

TODAY = dt.date(2026, 12, 18)
UTC = dt.timezone.utc


@pytest.mark.parametrize(
    ("text", "label", "start", "end"),
    [
        ("2026-Q4", "2026-Q4", "2026-10-01", "2026-12-31"),
        ("2026-q1", "2026-Q1", "2026-01-01", "2026-03-31"),
        ("2024-Q1", "2024-Q1", "2024-01-01", "2024-03-31"),
        ("2026-11", "2026-11", "2026-11-01", "2026-11-30"),
        ("2024-02", "2024-02", "2024-02-01", "2024-02-29"),
        ("2026-12", "2026-12", "2026-12-01", "2026-12-31"),
        ("2025", "2025", "2025-01-01", "2025-12-31"),
        ("2024", "2024", "2024-01-01", "2024-12-31"),
        ("2026-11-03", "2026-11-03", "2026-11-03", "2026-11-03"),
        ("2026-11-01..2026-11-15", "2026-11-01..2026-11-15", "2026-11-01", "2026-11-15"),
        (" 2026-11-01 .. 2026-11-15 ", "2026-11-01..2026-11-15", "2026-11-01", "2026-11-15"),
        ("last-month", "2026-11", "2026-11-01", "2026-11-30"),
        ("LAST-QUARTER", "2026-Q3", "2026-07-01", "2026-09-30"),
        ("last-year", "2025", "2025-01-01", "2025-12-31"),
        ("this-month", "2026-12", "2026-12-01", "2026-12-31"),
        ("this-quarter", "2026-Q4", "2026-10-01", "2026-12-31"),
        ("this-year", "2026", "2026-01-01", "2026-12-31"),
    ],
)
def test_parse(text: str, label: str, start: str, end: str) -> None:
    period = parse_period(text, today=TODAY)
    assert (period.label, period.start.isoformat(), period.end.isoformat()) == (label, start, end)


def test_relative_periods_across_a_year_boundary() -> None:
    january = dt.date(2027, 1, 5)
    assert parse_period("last-month", today=january).label == "2026-12"
    assert parse_period("last-quarter", today=january).label == "2026-Q4"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("Q4", "Unknown period"),
        ("2026-13", "month must be 01 to 12"),
        ("2026-11-31", "not a valid date"),
        ("2026-11-30..2026-11-01", "end is before the start"),
        ("2025-01-01..2026-06-30", "at most 366 days"),
        ("2027-Q1", "has not started yet"),
        ("1999", "2000 or later"),
        ("2026-11-01..tomorrow", "YYYY-MM-DD"),
    ],
)
def test_invalid(text: str, message: str) -> None:
    with pytest.raises(PeriodError, match=message):
        parse_period(text, today=TODAY)


def test_a_leap_year_fits() -> None:
    assert parse_period("2024", today=TODAY).days == 366


def test_moments_cover_the_whole_last_day() -> None:
    period = parse_period("2026-11", today=TODAY)
    assert api_datetime(period.start_at) == "2026-11-01T00:00:00+00:00"
    assert api_datetime(period.end_at) == "2026-11-30T23:59:59+00:00"
    assert period.slug == "2026-11"
    assert parse_period("2026-11-01..2026-11-15", today=TODAY).slug == "2026-11-01_to_2026-11-15"


def test_api_datetime_converts_to_utc_and_drops_fractions() -> None:
    berlin = dt.timezone(dt.timedelta(hours=1))
    assert api_datetime(dt.datetime(2026, 12, 1, 0, 30, 15, 999999, tzinfo=berlin)) == "2026-11-30T23:30:15+00:00"
    with pytest.raises(ValueError, match="time-zone-aware"):
        api_datetime(dt.datetime(2026, 12, 1))


def test_window_of_a_finished_period() -> None:
    period = parse_period("2026-11", today=TODAY)
    window = period.window(dt.datetime(2026, 12, 18, 10, tzinfo=UTC))
    assert window.complete
    assert (window.start, window.end) == (period.start, period.end)
    assert window.end_at == period.end_at


def test_window_of_a_running_period_ends_now() -> None:
    period = parse_period("2026-Q4", today=TODAY)
    now = dt.datetime(2026, 12, 18, 10, 15, 30, 123456, tzinfo=UTC)
    window = period.window(now)
    assert not window.complete
    assert window.end == dt.date(2026, 12, 18)
    assert api_datetime(window.end_at) == "2026-12-18T10:15:30+00:00"


def test_window_before_the_period_starts() -> None:
    period = Period("2027-Q1", dt.date(2027, 1, 1), dt.date(2027, 3, 31))
    with pytest.raises(PeriodError, match="not started"):
        period.window(dt.datetime(2026, 12, 18, tzinfo=UTC))


def test_last_second_of_the_period_counts_as_over() -> None:
    period = parse_period("2026-11", today=TODAY)
    assert period.window(dt.datetime(2026, 11, 30, 23, 59, 59, tzinfo=UTC)).complete
    assert not period.window(dt.datetime(2026, 11, 30, 23, 59, 58, tzinfo=UTC)).complete
