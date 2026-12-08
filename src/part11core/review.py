"""Audit trail review (21 CFR 11.10(e): audit trails available for review and copying).

``record_history`` returns a record's full history in a form a reviewer can read: who, what,
when and why, with each changed field's previous and new value. ``verify_controls`` confirms
that the database controls themselves are intact.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Any

import psycopg

# Bookkeeping columns that change on every write and add nothing to a reviewer's view
_HIDDEN_FIELDS = frozenset({"version"})


@dataclass(frozen=True)
class FieldChange:
    field: str
    old: Any
    new: Any


@dataclass(frozen=True)
class AuditEntry:
    entry_id: int
    occurred_at: datetime
    actor: str
    action: str
    reason: str | None
    record_version: int
    changes: tuple[FieldChange, ...] = field(default_factory=tuple)
    data: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class ControlProblem:
    object_name: str
    problem: str


def record_history(conn: psycopg.Connection, table: str, record_id: str) -> list[AuditEntry]:
    """Every audit entry for one record, oldest first, including signatures."""
    # The audited JSON is read as text and parsed with exact decimals: a float would round
    # numbers and hide a change of recorded precision (0.10 to 0.100)
    # Binary results: timestamps are read the same way whatever the session's DateStyle
    rows = conn.cursor(binary=True).execute(
        "SELECT a.id, a.occurred_at, a.actor, a.action, a.reason, a.record_version,"
        " a.old_data::text, a.new_data::text"
        " FROM part11.audit_log a"
        " JOIN part11.regulated_table rt ON rt.table_name = a.table_name"
        " WHERE rt.table_oid = %s::regclass AND a.record_id = %s"
        " ORDER BY a.id",
        (table, str(record_id)),
    ).fetchall()
    entries = []
    for entry_id, at, actor, action, reason, version, old_text, new_text in rows:
        old, new = _load(old_text), _load(new_text)
        changes: tuple[FieldChange, ...] = ()
        if action in ("INSERT", "UPDATE", "SOFT_DELETE", "SCHEMA"):
            old = old or {}
            changes = tuple(
                FieldChange(k, old.get(k), new.get(k))
                for k in sorted(set(old) | set(new))
                if k not in _HIDDEN_FIELDS and _canonical(old.get(k)) != _canonical(new.get(k))
            )
        entries.append(AuditEntry(entry_id, at, actor, action, reason, version, changes, new))
    return entries


def _load(text: str | None) -> Any:
    return None if text is None else json.loads(text, parse_float=Decimal)


def _canonical(value: Any) -> str:
    """Exact text form for comparison: 1 and true, or 0.10 and 0.100, are different results."""
    return json.dumps(value, sort_keys=True, default=lambda d: f"decimal:{d}")


def verify_controls(conn: psycopg.Connection) -> list[ControlProblem]:
    """Return every problem with the database controls. An empty list means all intact.

    On an autocommit connection each regulated table is checked in its own statement, so
    verification holds at most one table lock at a time (CORE-SYS-009).
    """
    if conn.autocommit:
        rows = []
        for (oid,) in _regulated_oids(conn):
            rows += conn.execute("SELECT object_name, problem FROM part11.verify_controls_table(%s)",
                                 (oid,)).fetchall()
        # Last, so a change made while the tables were being checked (a table dropped behind
        # the controls, for example) is reported by this run, not only the next one
        rows += conn.execute("SELECT object_name, problem FROM part11.verify_controls_global()").fetchall()
    else:
        rows = conn.execute("SELECT object_name, problem FROM part11.verify_controls()").fetchall()
    return [ControlProblem(r[0], r[1]) for r in rows]


def _regulated_oids(conn: psycopg.Connection) -> list[tuple[int]]:
    return conn.execute("SELECT table_oid FROM part11.regulated_table ORDER BY table_name").fetchall()


@dataclass(frozen=True)
class RecordProblem:
    table_name: str
    record_id: str
    problem: str


def verify_records(conn: psycopg.Connection) -> list[RecordProblem]:
    """Reconcile live data with the audit trail (CORE-AUD-011).

    Reports rows that differ from their newest audited state, rows with no audit entry,
    audited records missing from their table, and signatures that do not match their SIGN
    entries in either direction. An empty list means data and audit trail agree.
    """
    if conn.autocommit:
        rows = []
        for (oid,) in _regulated_oids(conn):
            rows += conn.execute("SELECT table_name, record_id, problem FROM part11.verify_records_table(%s)",
                                 (oid,)).fetchall()
        rows += conn.execute("SELECT table_name, record_id, problem FROM part11.verify_signatures()").fetchall()
    else:
        rows = conn.execute("SELECT table_name, record_id, problem FROM part11.verify_records()").fetchall()
    return [RecordProblem(r[0], r[1], r[2]) for r in rows]


def rebaseline_table(conn: psycopg.Connection, table: str) -> int:
    """Record an approved schema change in the audit trail. Call inside ``audited_transaction``
    as the schema owner, with the change control reference as the reason. Returns the number
    of records rebaselined."""
    return conn.execute("SELECT part11.rebaseline_table(%s::regclass)", (table,)).fetchone()[0]


@dataclass(frozen=True)
class DeploymentWarning:
    item: str
    warning: str


def verify_deployment(conn: psycopg.Connection) -> list[DeploymentWarning]:
    """Advisory checks on how the database is deployed (CORE-SYS-011).

    These do not prove tampering; they flag set-ups that weaken the controls' guarantees: a
    core schema owner that is a superuser or can log in directly, a missing read-only
    verification role, and prepared transactions enabled or open. The other deployment
    requirements (README) cannot be checked from inside the database.
    """
    warnings: list[DeploymentWarning] = []
    owner = conn.execute(
        "SELECT r.rolname, r.rolcanlogin, r.rolsuper FROM pg_namespace n"
        " JOIN pg_roles r ON r.oid = n.nspowner WHERE n.nspname = 'part11'"
    ).fetchone()
    if owner is None:
        return [DeploymentWarning("part11", "core schema not found")]
    name, can_login, is_super = owner
    if is_super:
        warnings.append(DeploymentWarning(name, "the core schema is owned by a superuser; use a dedicated NOLOGIN owner role"))
    if can_login:
        warnings.append(DeploymentWarning(
            name, "the core schema owner can log in directly; make it NOLOGIN and use it only through audited break-glass SET ROLE"))
    if conn.execute("SELECT to_regrole('part11_verify') IS NULL").fetchone()[0]:
        warnings.append(DeploymentWarning(
            "part11_verify",
            "the read-only verification role does not exist; create it and apply its grants"
            " (README, deployment requirements)"))
    # A prepared transaction outlives its session, and one prepared inside an audited block
    # would hold the audit-trail lock with no idle limit
    prepared_allowed, prepared_open = conn.execute(
        "SELECT current_setting('max_prepared_transactions')::int,"
        " (SELECT count(*) FROM pg_prepared_xacts WHERE database = current_database())"
    ).fetchone()
    if prepared_allowed > 0:
        warnings.append(DeploymentWarning(
            "max_prepared_transactions",
            "prepared transactions are enabled; set max_prepared_transactions = 0 so no transaction"
            " can hold the audit-trail lock after its session ends"))
    if prepared_open:
        warnings.append(DeploymentWarning(
            "pg_prepared_xacts", f"{prepared_open} prepared transaction(s) are open in this database"))
    return warnings
