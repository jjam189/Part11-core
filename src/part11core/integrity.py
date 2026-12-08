"""Verification that does not trust the database's own code (CORE-AUD-012, CORE-SYS-006).

``verify_audit_chain`` in the database is convenient, but a database superuser could replace
it, or the hash function it uses, with one that always reports a clean chain. The checks here
run in the application process instead:

* ``verify_chain_independently`` recomputes every hash in Python from the stored entries,
  using only PostgreSQL's built-in jsonb text output;
* ``verify_function_integrity`` compares every core database function with the fingerprint
  manifest shipped inside this package, so a replaced function is reported.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import timezone
from importlib import resources

import psycopg

from part11core.db import ChainProblem

GENESIS_HASH = "0" * 64
_SEP = "\x1f"
MANIFEST_NAME = "function_manifest.json"

_ENTRY_SQL = (
    "SELECT id, occurred_at, actor, reason, table_name, record_id, action, record_version,"
    " old_data::text, new_data::text, prev_hash, row_hash FROM part11.audit_log ORDER BY id"
)


def audit_row_hash(prev_hash, entry_id, occurred_at, actor, reason, table_name, record_id,
                   action, record_version, old_data_text, new_data_text) -> str:
    """Python implementation of part11.audit_row_hash, kept byte-for-byte compatible."""
    stamp = occurred_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    joined = _SEP.join([
        prev_hash, str(entry_id), stamp, actor, reason or "", table_name, record_id, action,
        str(record_version), old_data_text or "", new_data_text,
    ])
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def verify_chain_independently(conn: psycopg.Connection) -> list[ChainProblem]:
    """Recompute the whole chain in Python. An empty list means the chain is intact."""
    problems: list[ChainProblem] = []
    prev, last = GENESIS_HASH, 0
    # Read the chain state first, then check entries up to it: entries committed while the
    # check runs are left for the next run instead of raising a false alarm.
    state = conn.execute("SELECT last_id, last_hash FROM part11.chain_state").fetchone()
    if state is None:
        return [ChainProblem(0, "chain state is missing")]
    # A server-side cursor streams entries, so memory stays flat however long the trail is
    with _transaction_if_needed(conn), conn.cursor(name="part11_chain_scan", binary=True) as cur:
        cur.itersize = 2000
        cur.execute(_ENTRY_SQL.replace("ORDER BY id", "WHERE id <= %s ORDER BY id"), (state[0],))
        for (entry_id, at, actor, reason, table, record, action, version,
             old_text, new_text, prev_hash, row_hash) in cur:
            if entry_id != last + 1:
                problems.append(ChainProblem(entry_id, f"entry IDs are not consecutive (expected {last + 1})"))
            if prev_hash != prev:
                problems.append(ChainProblem(entry_id, "prev_hash does not match the preceding entry"))
            expected = audit_row_hash(prev_hash, entry_id, at, actor, reason, table, record,
                                      action, version, old_text, new_text)
            if row_hash != expected:
                problems.append(ChainProblem(entry_id, "row_hash does not match the entry content (recomputed independently)"))
            prev, last = row_hash, entry_id

    if (last, prev) != tuple(state):
        problems.append(ChainProblem(last, "chain state does not match the newest entry"))
    # Entries committed after the chain state was read are checked by the next run, but the
    # chain state must always match the newest entry. One statement reads both from a single
    # snapshot, so a concurrent write cannot raise a false alarm, while a chain state rewound
    # or advanced behind the controls is reported by this verifier too.
    newest = conn.execute(
        "SELECT cs.last_id, cs.last_hash, (SELECT max(a.id) FROM part11.audit_log a),"
        " (SELECT a.row_hash FROM part11.audit_log a WHERE a.id = cs.last_id)"
        " FROM part11.chain_state cs"
    ).fetchone()
    if newest is None or newest[0] != (newest[2] or 0) or (newest[2] and newest[1] != newest[3]):
        problems.append(ChainProblem(newest[2] if newest else 0,
                                     "chain state does not match the newest entry (entries hidden or missing)"))
    return problems


def _transaction_if_needed(conn: psycopg.Connection):
    """Named cursors need a transaction; open one only if none is open."""
    from contextlib import nullcontext
    from psycopg.pq import TransactionStatus

    if conn.info.transaction_status == TransactionStatus.INTRANS:
        return nullcontext()
    return conn.transaction()


@dataclass(frozen=True)
class FunctionProblem:
    function: str
    problem: str


# Full definitions: pg_get_functiondef covers body, arguments, return type, STRICT, SECURITY
# DEFINER, volatility, parallel safety, leakproof, cost and settings. Core table triggers
# and the DDL event triggers are fingerprinted too, so a same-named object pointed at a
# different function or event is reported.
_FUNCTION_SQL = (
    "SELECT 'function ' || p.oid::regprocedure::text, pg_get_functiondef(p.oid)"
    " FROM pg_proc p WHERE p.pronamespace = 'part11'::regnamespace"
    " UNION ALL"
    " SELECT 'trigger ' || c.relname || '.' || g.tgname, pg_get_triggerdef(g.oid) || ' enabled=' || g.tgenabled::text"
    " FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid"
    " WHERE c.relnamespace = 'part11'::regnamespace AND NOT g.tgisinternal"
    " UNION ALL"
    " SELECT 'event trigger ' || e.evtname,"
    " concat_ws(' ', e.evtevent, e.evtfoid::regprocedure::text, e.evtenabled::text, e.evttags::text)"
    " FROM pg_event_trigger e WHERE e.evtname LIKE 'part11%%'"
    " ORDER BY 1"
)


def function_fingerprints(conn: psycopg.Connection) -> dict[str, str]:
    """SHA-256 of each core function's full definition, core trigger and event trigger."""
    return {
        name: hashlib.sha256(definition.encode("utf-8")).hexdigest()
        for name, definition in conn.execute(_FUNCTION_SQL).fetchall()
    }


def shipped_manifest() -> dict[str, str]:
    text = (resources.files("part11core") / MANIFEST_NAME).read_text(encoding="utf-8")
    return json.loads(text)["functions"]


def verify_function_integrity(conn: psycopg.Connection) -> list[FunctionProblem]:
    """Compare live core functions with the shipped manifest. Empty list means all match."""
    expected, live = shipped_manifest(), function_fingerprints(conn)
    problems = [FunctionProblem(f, "function is missing") for f in sorted(set(expected) - set(live))]
    problems += [FunctionProblem(f, "unexpected function in the core schema") for f in sorted(set(live) - set(expected))]
    problems += [
        FunctionProblem(f, "function differs from the shipped version (replaced or altered)")
        for f in sorted(set(expected) & set(live)) if expected[f] != live[f]
    ]
    return problems


_SNAPSHOT_TABLES_SQL = (
    "SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,"
    " pg_get_expr(d.adbin, d.adrelid)"
    " FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped"
    " LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum"
    " WHERE c.relnamespace = 'part11'::regnamespace AND c.relkind = 'r' ORDER BY c.relname, a.attnum"
)
_SNAPSHOT_CONSTRAINTS_SQL = (
    "SELECT c.relname, k.conname, pg_get_constraintdef(k.oid) FROM pg_constraint k"
    " JOIN pg_class c ON c.oid = k.conrelid WHERE c.relnamespace = 'part11'::regnamespace ORDER BY 1, 2"
)


@dataclass(frozen=True)
class LedgerProblem:
    migration: str
    problem: str


def verify_migration_ledger(conn: psycopg.Connection) -> list[LedgerProblem]:
    """Compare the database's migration ledger with the migrations this package ships
    (CORE-SYS-001): an unknown row, an altered checksum or a shipped migration that is not
    applied is reported. Read-only; usable by the application and verification roles."""
    from part11core.db import _migration_files, _sha256

    shipped = {name: _sha256(sql) for name, sql in _migration_files()}
    applied = dict(conn.execute("SELECT name, sha256 FROM part11.schema_migration").fetchall())
    problems = [LedgerProblem(name, "ledger records a migration this version does not ship")
                for name in sorted(set(applied) - set(shipped))]
    problems += [LedgerProblem(name, "applied migration differs from the shipped version")
                 for name in sorted(set(applied) & set(shipped)) if applied[name] != shipped[name]]
    problems += [LedgerProblem(name, "shipped migration is not applied")
                 for name in sorted(set(shipped) - set(applied))]
    return problems


def schema_snapshot(conn: psycopg.Connection) -> str:
    """The effective core schema as one readable SQL document (docs/SCHEMA_SNAPSHOT.sql).

    Migrations redefine functions as the design evolves; this snapshot shows only the final
    definition of each table, constraint, trigger and function, for reviewers.
    """
    out = ["-- part11 core schema snapshot: the effective definitions after all migrations.",
           "-- Generated by scripts/build_manifest.py; a test fails if it is out of date.", ""]
    tables: dict[str, list[str]] = {}
    for table, col, typ, notnull, default in conn.execute(_SNAPSHOT_TABLES_SQL).fetchall():
        tables.setdefault(table, []).append(
            f"    {col} {typ}" + (" NOT NULL" if notnull else "") + (f" DEFAULT {default}" if default else ""))
    for table, columns in tables.items():
        out.append(f"CREATE TABLE part11.{table} (")
        out.append(",\n".join(columns))
        out.append(");")
        out.append("")
    for table, name, definition in conn.execute(_SNAPSHOT_CONSTRAINTS_SQL).fetchall():
        out.append(f"ALTER TABLE part11.{table} ADD CONSTRAINT {name} {definition};")
    out.append("")
    for name, definition in conn.execute(_FUNCTION_SQL).fetchall():
        if name.startswith("function "):
            out.append(definition.rstrip() + ";")
            out.append("")
    for name, definition in conn.execute(_FUNCTION_SQL).fetchall():
        if not name.startswith("function "):
            out.append(f"-- {name}: {definition}")
    out.append("")
    out.append("-- Indexes that are not part of a constraint")
    for (definition,) in conn.execute(_SNAPSHOT_INDEXES_SQL).fetchall():
        out.append(definition + ";")
    out.append("")
    out.append("-- Privileges held by roles other than the owner (PUBLIC included)")
    for line in conn.execute(_SNAPSHOT_GRANTS_SQL).fetchall():
        out.append(line[0])
    return "\n".join(out) + "\n"


_SNAPSHOT_INDEXES_SQL = """
SELECT pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid
WHERE c.relnamespace = 'part11'::regnamespace
  AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid)
ORDER BY 1
"""

_SNAPSHOT_GRANTS_SQL = """
SELECT format('-- %s on %s %s to %s', a.privilege_type, o.kind, o.name,
              CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END)
FROM (
    SELECT 'table' AS kind, 'part11.' || c.relname AS name, c.relowner AS owner,
           coalesce(c.relacl, acldefault('r', c.relowner)) AS acl
    FROM pg_class c WHERE c.relnamespace = 'part11'::regnamespace AND c.relkind = 'r'
    UNION ALL
    SELECT 'function', p.oid::regprocedure::text, p.proowner,
           coalesce(p.proacl, acldefault('f', p.proowner))
    FROM pg_proc p WHERE p.pronamespace = 'part11'::regnamespace
    UNION ALL
    SELECT 'schema', n.nspname::text, n.nspowner, coalesce(n.nspacl, acldefault('n', n.nspowner))
    FROM pg_namespace n WHERE n.nspname = 'part11'
) o CROSS JOIN LATERAL aclexplode(o.acl) a
WHERE a.grantee <> o.owner
ORDER BY o.kind, o.name, a.privilege_type
"""
