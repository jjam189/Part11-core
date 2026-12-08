"""Database access for the EM trending app: installation, reference data, reads and writes.

Every write goes through an audited transaction of the Part 11 core, so it is attributed to
the signed-in user and carries a reason when it changes an existing record.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime
from importlib import resources

import psycopg
from psycopg.rows import dict_row

from part11core.db import apply_migrations, audited_transaction
from part11core.identity import Principal

from .trends import Reading

TABLES = ("public.em_location", "public.em_limit", "public.em_result", "public.em_review")

SAMPLE_TYPES = ("Active air", "Settle plate", "Contact plate", "Glove print")
UNITS = {"Active air": "CFU/m³", "Settle plate": "CFU/4 h", "Contact plate": "CFU/plate", "Glove print": "CFU/glove"}

# EU GMP Annex 1 (2022), Table 6: maximum action limits for viable contamination. Grade A
# expects no growth. Alert levels are site-set from historical data; the values here are
# demonstration values only.
LIMITS = [
    # grade, sample type, alert level, action limit
    ("A", "Active air", 0, 0), ("A", "Settle plate", 0, 0), ("A", "Contact plate", 0, 0), ("A", "Glove print", 0, 0),
    ("B", "Active air", 5, 10), ("B", "Settle plate", 3, 5), ("B", "Contact plate", 3, 5), ("B", "Glove print", 3, 5),
    ("C", "Active air", 50, 100), ("C", "Settle plate", 25, 50), ("C", "Contact plate", 13, 25),
    ("D", "Active air", 100, 200), ("D", "Settle plate", 50, 100), ("D", "Contact plate", 25, 50),
]
LIMIT_BASIS = "Action limit: EU GMP Annex 1 (2022) Table 6. Alert level: demonstration value."

LOCATIONS = [
    # id, room, grade, sample type, description
    ("A-201-AIR", "201 Processing", "A", "Active air", "Biosafety cabinet BSC-1, work zone"),
    ("A-201-SET", "201 Processing", "A", "Settle plate", "Biosafety cabinet BSC-1, right of work zone"),
    ("A-201-GLV", "201 Processing", "A", "Glove print", "Operator gloves after each processing session"),
    ("B-201-AIR", "201 Processing", "B", "Active air", "Room centre, 1 m from BSC-1"),
    ("B-201-FLR", "201 Processing", "B", "Contact plate", "Floor in front of BSC-1"),
    ("B-201-SET", "201 Processing", "B", "Settle plate", "Pass-through hatch, room side"),
    ("C-202-AIR", "202 Gowning", "C", "Active air", "Gowning room, by the step-over bench"),
    ("C-202-CON", "202 Gowning", "C", "Contact plate", "Step-over bench, clean side"),
    ("D-203-AIR", "203 Corridor", "D", "Active air", "Corridor outside the gowning room"),
    ("D-203-CON", "203 Corridor", "D", "Contact plate", "Corridor floor at the gowning room door"),
]


def install(owner_conn: psycopg.Connection, actor: str) -> None:
    """Install the core, create the EM tables and register them as regulated tables. Run once,
    as the schema owner, before any data is written."""
    apply_migrations(owner_conn)
    owner_conn.commit()
    schema = resources.files(__package__).joinpath("schema.sql").read_text()
    with audited_transaction(owner_conn, actor=actor, reason="Install the EM trending schema and register its tables"):
        owner_conn.execute(schema)
        for table in TABLES:
            owner_conn.execute("SELECT part11.register_table(%s)", (table,))


def load_reference_data(conn: psycopg.Connection, actor: str) -> None:
    with audited_transaction(conn, actor=actor, reason="Load EM limits and sampling locations"):
        for grade, sample_type, alert, action in LIMITS:
            conn.execute(
                "INSERT INTO em_limit (id, grade, sample_type, alert_level, action_limit, basis) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (f"{grade}-{sample_type.upper().replace(' ', '-')}", grade, sample_type, alert, action, LIMIT_BASIS))
        for loc in LOCATIONS:
            conn.execute("INSERT INTO em_location (id, room, grade, sample_type, description) "
                         "VALUES (%s, %s, %s, %s, %s)", loc)


@dataclass(frozen=True)
class NewResult:
    location_id: str
    sampled_at: datetime
    sampled_by: str
    cfu: int
    organism: str | None
    note: str = ""


def add_results(conn: psycopg.Connection, user: Principal, results: list[NewResult]) -> list[str]:
    """Record new results in one audited transaction. New records need no reason."""
    ids = []
    with audited_transaction(conn, actor=user.actor):
        for r in results:
            row = conn.execute(
                "INSERT INTO em_result (location_id, sampled_at, sampled_by, cfu, organism, note) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id::text",
                (r.location_id, r.sampled_at, r.sampled_by, r.cfu, r.organism or None, r.note)).fetchone()
            ids.append(row[0])
    return ids


def correct_result(conn: psycopg.Connection, user: Principal, result_id: str, expected_version: int,
                   cfu: int, organism: str | None, reason: str) -> int:
    """Correct a result. The reason is mandatory and the version check stops a correction made
    against a record someone else has changed in the meantime."""
    with audited_transaction(conn, actor=user.actor, reason=reason):
        row = conn.execute(
            "UPDATE em_result SET cfu = %s, organism = %s WHERE id = %s AND version = %s AND NOT is_deleted "
            "RETURNING version", (cfu, organism or None, result_id, expected_version)).fetchone()
        if row is None:
            raise StaleRecord("the result was changed by someone else; reload it and try again")
    return row[0]


class StaleRecord(Exception):
    pass


def create_review(conn: psycopg.Connection, user: Principal, review_id: str, start: date, end: date,
                  summary: dict, conclusion: str) -> None:
    with audited_transaction(conn, actor=user.actor):
        conn.execute("INSERT INTO em_review (id, period_start, period_end, summary, conclusion) "
                     "VALUES (%s, %s, %s, %s, %s)", (review_id, start, end, json.dumps(summary), conclusion))


def readings(conn: psycopg.Connection, start: date | None = None, end: date | None = None) -> list[Reading]:
    rows = conn.execute(
        """SELECT r.id::text, r.location_id, l.room, l.grade, l.sample_type, r.sampled_at, r.cfu,
                  r.organism, m.alert_level, m.action_limit, r.version
           FROM em_result r
           JOIN em_location l ON l.id = r.location_id
           JOIN em_limit m ON m.grade = l.grade AND m.sample_type = l.sample_type AND NOT m.is_deleted
           WHERE NOT r.is_deleted
             AND (%(start)s::date IS NULL OR r.sampled_at >= %(start)s::date)
             AND (%(end)s::date IS NULL OR r.sampled_at < %(end)s::date + 1)
           ORDER BY r.sampled_at""", {"start": start, "end": end}).fetchall()
    return [Reading(*row) for row in rows]


def locations(conn: psycopg.Connection) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            """SELECT l.*, m.alert_level, m.action_limit FROM em_location l
               JOIN em_limit m ON m.grade = l.grade AND m.sample_type = l.sample_type
               WHERE NOT l.is_deleted ORDER BY l.grade, l.id""").fetchall()


def limits(conn: psycopg.Connection) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM em_limit WHERE NOT is_deleted ORDER BY grade, sample_type").fetchall()


def result(conn: psycopg.Connection, result_id: str) -> dict | None:
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            """SELECT r.id::text AS id, r.location_id, r.sampled_at, r.sampled_by, r.cfu, r.organism, r.note,
                      r.version, l.room, l.grade, l.sample_type, l.description, m.alert_level, m.action_limit
               FROM em_result r JOIN em_location l ON l.id = r.location_id
               JOIN em_limit m ON m.grade = l.grade AND m.sample_type = l.sample_type
               WHERE r.id::text = %s""", (result_id,)).fetchone()


def review(conn: psycopg.Connection, review_id: str) -> dict | None:
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM em_review WHERE id = %s", (review_id,)).fetchone()
