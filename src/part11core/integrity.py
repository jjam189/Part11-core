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
    with conn.cursor() as cur:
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
    return problems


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
