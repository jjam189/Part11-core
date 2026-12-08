"""Environmental monitoring trend rules.

Pure functions over result rows, so the rules can be read, reviewed and tested on their
own. EU GMP Annex 1 (2022) asks that trending covers increasing numbers of excursions and
consecutive excursions from alert levels; the rules below implement those two, plus two
common practices: the same organism behind excursions at several locations, and objectionable
organisms (spore formers and moulds) in Grade A or B.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta

# Genera treated as objectionable in Grade A and B (spore formers and moulds survive
# routine disinfection). A client's contamination control strategy sets its own list.
OBJECTIONABLE_GENERA = ("Bacillus", "Clostridium", "Aspergillus", "Penicillium", "Cladosporium", "Fusarium")


@dataclass(frozen=True)
class Reading:
    result_id: str
    location_id: str
    room: str
    grade: str
    sample_type: str
    sampled_at: datetime
    cfu: int
    organism: str | None
    alert_level: int
    action_limit: int
    version: int = 1


def classify(cfu: int, alert_level: int, action_limit: int) -> str:
    """'action' above the action limit, 'alert' above the alert level, otherwise 'ok'.
    In Grade A both are 0, so any growth is an action excursion."""
    if cfu > action_limit:
        return "action"
    if cfu > alert_level:
        return "alert"
    return "ok"


@dataclass(frozen=True)
class Excursion:
    reading: Reading
    level: str          # 'alert' or 'action'


@dataclass(frozen=True)
class TrendFlag:
    rule: str
    detail: str
    location_ids: tuple[str, ...]
    result_ids: tuple[str, ...]
    first: datetime
    last: datetime


def excursions(readings: list[Reading]) -> list[Excursion]:
    found = []
    for r in sorted(readings, key=lambda r: r.sampled_at):
        level = classify(r.cfu, r.alert_level, r.action_limit)
        if level != "ok":
            found.append(Excursion(r, level))
    return found


def consecutive_excursions(readings: list[Reading], run: int = 2) -> list[TrendFlag]:
    """Two or more results in a row above the alert level at one location."""
    flags = []
    by_location: dict[str, list[Reading]] = defaultdict(list)
    for r in readings:
        by_location[r.location_id].append(r)
    for location_id, rows in sorted(by_location.items()):
        streak: list[Reading] = []
        for r in sorted(rows, key=lambda r: r.sampled_at) + [None]:
            if r is not None and classify(r.cfu, r.alert_level, r.action_limit) != "ok":
                streak.append(r)
                continue
            if len(streak) >= run:
                flags.append(TrendFlag(
                    "Consecutive excursions",
                    f"{len(streak)} results in a row above the alert level at {location_id}",
                    (location_id,), tuple(s.result_id for s in streak),
                    streak[0].sampled_at, streak[-1].sampled_at))
            streak = []
    return flags


def increasing_excursions(readings: list[Reading], month: date) -> list[TrendFlag]:
    """More excursions in a room this month than in either of the two months before, and
    at least three."""
    def month_key(d: datetime | date) -> tuple[int, int]:
        return (d.year, d.month)

    this = month_key(month)
    previous = [month_key(month.replace(day=1) - timedelta(days=1))]
    previous.append(month_key(date(*previous[0], 1) - timedelta(days=1)))
    counts: dict[str, dict[tuple[int, int], list[Reading]]] = defaultdict(lambda: defaultdict(list))
    for e in excursions(readings):
        counts[e.reading.room][month_key(e.reading.sampled_at)].append(e.reading)
    flags = []
    for room, by_month in sorted(counts.items()):
        now = by_month.get(this, [])
        before = [len(by_month.get(m, [])) for m in previous]
        if len(now) >= 3 and len(now) > max(before):
            flags.append(TrendFlag(
                "Increasing excursions",
                f"{room}: {len(now)} excursions in {date(*this, 1):%B}, up from {before[1]} in "
                f"{date(*previous[1], 1):%B} and {before[0]} in {date(*previous[0], 1):%B}",
                tuple(sorted({r.location_id for r in now})), tuple(r.result_id for r in now),
                min(r.sampled_at for r in now), max(r.sampled_at for r in now)))
    return flags


def organism_spread(readings: list[Reading], locations: int = 3, days: int = 30) -> list[TrendFlag]:
    """The same organism behind excursions at three or more locations within 30 days, which
    points to a common source. Low counts of skin flora turn up everywhere and are not counted."""
    flags = []
    by_organism: dict[str, list[Reading]] = defaultdict(list)
    for e in excursions(readings):
        if e.reading.organism:
            by_organism[e.reading.organism].append(e.reading)
    for organism, rows in sorted(by_organism.items()):
        rows.sort(key=lambda r: r.sampled_at)
        for i, start in enumerate(rows):
            window = [r for r in rows[i:] if r.sampled_at - start.sampled_at <= timedelta(days=days)]
            places = sorted({r.location_id for r in window})
            if len(places) >= locations:
                flags.append(TrendFlag(
                    "Organism at several locations",
                    f"{organism} behind excursions at {len(places)} locations within {days} days",
                    tuple(places), tuple(r.result_id for r in window),
                    window[0].sampled_at, window[-1].sampled_at))
                break
    return flags


def objectionable_organisms(readings: list[Reading]) -> list[TrendFlag]:
    """Spore formers and moulds recovered in Grade A or B."""
    flags = []
    for r in sorted(readings, key=lambda r: r.sampled_at):
        if r.grade in ("A", "B") and r.organism and r.organism.split()[0] in OBJECTIONABLE_GENERA:
            flags.append(TrendFlag(
                "Objectionable organism in Grade A/B",
                f"{r.organism} at {r.location_id} (Grade {r.grade})",
                (r.location_id,), (r.result_id,), r.sampled_at, r.sampled_at))
    return flags


def all_flags(readings: list[Reading], month: date) -> list[TrendFlag]:
    flags = (consecutive_excursions(readings) + increasing_excursions(readings, month)
             + organism_spread(readings) + objectionable_organisms(readings))
    return sorted(flags, key=lambda f: (f.first, f.rule))
