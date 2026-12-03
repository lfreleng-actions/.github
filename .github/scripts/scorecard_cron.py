# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Read when a Scorecard cron runs, in UTC.

scorecard_slots.py imports this module. sunday_minute() reads a weekly
Sunday cron's minute of the day, and sunday_minutes() every minute of a
UTC Sunday any cron may run in. GitHub Actions reads a schedule item's
cron in the IANA timezone its 'timezone' key names, UTC when it has
none, so a cron is shifted by each offset its zone takes over this year
and the next, daylight saving included. A zone this interpreter does
not know is held at every offset a zone may have, so no suggested slot
can fall where it runs.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MINUTES_PER_DAY = 24 * 60
MONTHS = (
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
)
WEEKDAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
SUNDAYS = ({0}, {7}, {0, 7})
MONTH_DAYS = (31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)  # in a leap year
UTC_OFFSETS = frozenset({0})
# Every offset a timezone may take, in minutes east of UTC.
ANY_OFFSET = frozenset(range(-12 * 60, 14 * 60 + 1, 15))
SAMPLES_PER_DAY = 4
SAMPLE_DAYS = 2 * 366


@cache
def zone_offsets(name: str) -> frozenset[int] | None:
    """Return the offsets, in minutes east of UTC, zone name takes, or None.

    The zone is sampled every six hours from the start of this year to
    the end of the next, so both sides of each daylight-saving change
    count. None when the name is not a timezone this interpreter knows.
    """
    try:
        zone = ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return None
    start = datetime(datetime.now(UTC).year, 1, 1, tzinfo=UTC)
    step = timedelta(hours=24 // SAMPLES_PER_DAY)
    offsets = set[int]()
    for n in range(SAMPLE_DAYS * SAMPLES_PER_DAY):
        offset = (start + n * step).astimezone(zone).utcoffset()
        offsets.add(int(offset.total_seconds()) // 60 if offset else 0)
    return frozenset(offsets)


def schedule_offsets(
    zones: list[str], crons: int
) -> tuple[frozenset[int], tuple[str, ...]]:
    """Return the offsets a file's crons may run at, and the zones that set them.

    zones holds the 'timezone' value of each schedule item that has one.
    The line-based reader does not pair a timezone with its cron, so
    every cron in the file is held at every zone's offsets, and at UTC
    too when fewer items name a zone than there are crons. The zones
    come back empty when every offset is UTC's, so the schedule sits on
    the grid.
    """
    offsets = set[int]() if zones and len(zones) >= crons else {0}
    for zone in zones:
        offsets |= zone_offsets(zone) or ANY_OFFSET
    if offsets == UTC_OFFSETS:
        return UTC_OFFSETS, ()
    return frozenset(offsets), tuple(sorted(set(zones)))


def field_values(
    text: str, low: int, high: int, names: tuple[str, ...] = (), base: int = 0
) -> set[int] | None:
    """Return the values a cron field matches, or None when it does not parse.

    names spells the values from base upward, as month and weekday names
    do. A field is a comma list of '*', 'n' or 'n-m', each with an
    optional '/step'; 'n/step' runs from n to high.
    """

    def number(word: str) -> int | None:
        if word.isascii() and word.isdigit():
            return int(word)
        return names.index(word) + base if word in names else None

    values: set[int] = set()
    for item in text.lower().split(","):
        span, slash, step_text = item.partition("/")
        step = int(step_text) if step_text.isascii() and step_text.isdigit() else 0
        if slash and step < 1:
            return None
        first, dash, last = span.partition("-")
        start = low if span == "*" else number(first)
        end = high if span == "*" or (slash and not dash) else start
        if dash:
            end = number(last)
        if start is None or end is None or not low <= start <= end <= high:
            return None
        values.update(range(start, end + 1, step or 1))
    return values


def sunday_minute(cron: str) -> int | None:
    """Return the minute of day for a weekly Sunday cron, else None.

    The cron's meaning decides, not its spelling: a month of '1-12' or
    '*/1' runs every month as '*' does. A day of month must start with
    '*', since cron runs a job when either a restricted day of month or
    the weekday matches, so '1-31' runs it every day.
    """
    fields = cron.split()
    if len(fields) != 5:  # noqa: PLR2004
        return None
    minute, hour, day, month, weekday = fields
    if not day.startswith("*") or field_values(day, 1, 31) != set(range(1, 32)):
        return None
    if field_values(month, 1, 12, MONTHS, 1) != set(range(1, 13)):
        return None
    if field_values(weekday, 0, 7, WEEKDAYS) not in SUNDAYS:
        return None
    minutes, hours = field_values(minute, 0, 59), field_values(hour, 0, 23)
    if not (minutes and hours and len(minutes) == 1 and len(hours) == 1):
        return None
    return hours.pop() * 60 + minutes.pop()


def sunday_minutes(cron: str, offsets: frozenset[int] = UTC_OFFSETS) -> set[int]:
    """Return every minute of the UTC day a cron may run in on a Sunday.

    A daily schedule, or one whose restricted day of month may fall on a
    Sunday, holds its minutes there as a weekly Sunday one does; a day no
    selected month has, such as the 31st of February, never falls on one.
    The cron runs at local time offset by each of offsets, minutes east
    of UTC, so a Saturday evening west of UTC may run on a UTC Sunday.
    """
    fields = cron.split()
    if len(fields) != 5:  # noqa: PLR2004
        return set()
    minute, hour, day, month, weekday = fields
    minutes, hours = field_values(minute, 0, 59), field_values(hour, 0, 23)
    weekdays, days = field_values(weekday, 0, 7, WEEKDAYS), field_values(day, 1, 31)
    months = field_values(month, 1, 12, MONTHS, 1)
    if not (minutes and hours and weekdays and days and months):
        return set()
    by_weekday = day[0] == "*" or weekday[0] != "*"
    by_day = day[0] != "*" and min(days) <= max(MONTH_DAYS[m - 1] for m in months)
    # A restricted day of month may fall on any weekday.
    days_run = set(range(7)) if by_day else set[int]()
    days_run |= {w % 7 for w in weekdays} if by_weekday else set()
    week = 7 * MINUTES_PER_DAY
    local = {
        d * MINUTES_PER_DAY + h * 60 + m
        for d in days_run
        for h in hours
        for m in minutes
    }
    shifted = ((t - offset) % week for t in local for offset in offsets)
    return {t for t in shifted if t < MINUTES_PER_DAY}
