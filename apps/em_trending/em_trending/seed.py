"""Three months of demonstration EM data for Suite 2, with a story planted in November.

The background counts are random but reproducible (fixed seed) and kept below the alert
levels, so every excursion in the data is one of the planted events below:

* Room 202 (gowning, Grade C): excursions rise from none in September and one in October to
  four in November, three of them in a row on the bench contact plate.
* Room 201 floor (Grade B): two excursions in a row, the second above the action limit with
  Bacillus cereus, a spore former.
* Grade A glove print: 1 CFU of Staphylococcus epidermidis, an action excursion.
* Micrococcus luteus recovered at three locations within a month.
* A transcription error: 410 CFU entered for a corridor air sample whose plate read 41.
"""

from __future__ import annotations

import math
import random
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from .store import LOCATIONS, NewResult

START = date(2026, 9, 1)
END = date(2026, 11, 30)
SITE_TIME = ZoneInfo("America/New_York")

# Mean count per location type for the random background
BACKGROUND = {
    ("A", "Active air"): 0.0, ("A", "Settle plate"): 0.0, ("A", "Glove print"): 0.0,
    ("B", "Active air"): 0.5, ("B", "Contact plate"): 0.6, ("B", "Settle plate"): 0.3,
    ("C", "Active air"): 14.0, ("C", "Contact plate"): 3.0,
    ("D", "Active air"): 32.0, ("D", "Contact plate"): 6.0,
}
BACKGROUND_ORGANISMS = ["Micrococcus luteus", "Staphylococcus epidermidis", "Staphylococcus hominis",
                        "Kocuria rhizophila", "Corynebacterium sp."]
ALERT = {("B", "Active air"): 5, ("B", "Contact plate"): 3, ("B", "Settle plate"): 3,
         ("C", "Active air"): 50, ("C", "Contact plate"): 13,
         ("D", "Active air"): 100, ("D", "Contact plate"): 25}

# (location, date, cfu, organism): planted results replace the background for that day
PLANTED = {
    ("C-202-CON", date(2026, 10, 13)): (15, "Staphylococcus hominis"),
    ("C-202-CON", date(2026, 11, 3)): (16, "Staphylococcus epidermidis"),
    ("C-202-CON", date(2026, 11, 10)): (18, "Micrococcus luteus"),
    ("C-202-CON", date(2026, 11, 17)): (21, "Staphylococcus epidermidis"),
    ("C-202-AIR", date(2026, 11, 24)): (58, "Micrococcus luteus"),
    ("B-201-FLR", date(2026, 11, 16)): (4, "Micrococcus luteus"),
    ("B-201-FLR", date(2026, 11, 18)): (7, "Bacillus cereus"),
    ("A-201-GLV", date(2026, 11, 18)): (1, "Staphylococcus epidermidis"),
}
TYPO = ("D-203-AIR", date(2026, 11, 24), 410, 41)   # location, date, as entered, as read


def _poisson(rng: random.Random, mean: float) -> int:
    if mean <= 0:
        return 0
    limit, k, p = math.exp(-mean), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def sampling_days(grade: str) -> list[date]:
    """Grade A and B are sampled every processing day (Monday, Wednesday, Friday); Grade C
    and D weekly on Tuesday."""
    weekdays = {0, 2, 4} if grade in "AB" else {1}
    days, d = [], START
    while d <= END:
        if d.weekday() in weekdays:
            days.append(d)
        d += timedelta(days=1)
    # Planted events can fall on other days (an extra session)
    return days


def generate(seed: int = 20261130) -> tuple[list[list[NewResult]], NewResult]:
    """Return the results grouped by sampling session (one audited transaction each), in date
    order, and the mistyped result (entered on its own so the demo can correct it)."""
    rng = random.Random(seed)
    sessions: dict[date, list[NewResult]] = {}
    planted_days = {(loc, d) for loc, d in PLANTED}
    typo = None
    for loc_id, _room, grade, sample_type, _desc in LOCATIONS:
        days = set(sampling_days(grade)) | {d for loc, d in planted_days if loc == loc_id}
        hour = {"A": 10, "B": 11, "C": 13, "D": 14}[grade]
        for d in sorted(days):
            when = datetime(d.year, d.month, d.day, hour, rng.randint(0, 50), tzinfo=SITE_TIME)
            who = "M. Chen" if d.day % 2 else "T. Nguyen"
            if (loc_id, d) == TYPO[:2]:
                typo = NewResult(loc_id, when, who, TYPO[2], "Staphylococcus hominis")
                continue
            if (loc_id, d) in PLANTED:
                cfu, organism = PLANTED[(loc_id, d)]
            else:
                cfu = _poisson(rng, BACKGROUND[(grade, sample_type)])
                alert = ALERT.get((grade, sample_type))
                if alert is not None:
                    cfu = min(cfu, alert)          # the background never makes an excursion
                organism = rng.choice(BACKGROUND_ORGANISMS) if cfu and grade in "AB" else None
            sessions.setdefault(d, []).append(NewResult(loc_id, when, who, cfu, organism))
    return [sessions[d] for d in sorted(sessions)], typo
