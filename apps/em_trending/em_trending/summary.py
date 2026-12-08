"""The monthly trend summary: what the QA reviewer is shown and what the signed review keeps."""

from __future__ import annotations

import calendar
from collections import Counter
from datetime import date

from . import trends
from .trends import Reading


def month_bounds(month: date) -> tuple[date, date]:
    first = month.replace(day=1)
    return first, first.replace(day=calendar.monthrange(first.year, first.month)[1])


def review_id(month: date) -> str:
    return f"EMR-{month.year:04d}-{month.month:02d}"


def build(readings: list[Reading], month: date) -> dict:
    """Summarise one month. Trend rules that look back (increasing excursions) are given the
    readings from earlier months too; everything reported is restricted to the month."""
    start, end = month_bounds(month)
    in_month = [r for r in readings if start <= r.sampled_at.date() <= end]
    excursions = trends.excursions(in_month)
    flags = [f for f in trends.all_flags(readings, start) if start <= f.last.date() <= end]

    by_grade = {}
    for grade in "ABCD":
        rows = [r for r in in_month if r.grade == grade]
        levels = Counter(e.level for e in excursions if e.reading.grade == grade)
        by_grade[grade] = {"samples": len(rows), "alert": levels["alert"], "action": levels["action"]}

    return {
        "period": {"start": start.isoformat(), "end": end.isoformat()},
        "samples": len(in_month),
        "by_grade": by_grade,
        "excursions": [
            {"result_id": e.reading.result_id, "result_version": e.reading.version,
             "location_id": e.reading.location_id, "room": e.reading.room, "grade": e.reading.grade,
             "sample_type": e.reading.sample_type, "sampled_at": e.reading.sampled_at.isoformat(),
             "cfu": e.reading.cfu, "alert_level": e.reading.alert_level,
             "action_limit": e.reading.action_limit, "level": e.level, "organism": e.reading.organism}
            for e in excursions
        ],
        "trend_flags": [
            {"rule": f.rule, "detail": f.detail, "locations": list(f.location_ids),
             "first": f.first.isoformat(), "last": f.last.isoformat(), "results": len(f.result_ids)}
            for f in flags
        ],
    }
