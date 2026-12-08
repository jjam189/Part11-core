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
    with conn.cursor() as cur:
        cur.execute(_ENTRY_SQL)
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

    state = conn.execute("SELECT last_id, last_hash FROM part11.chain_state").fetchone()
    if state is None or tuple(state) != (last, prev):
        problems.append(ChainProblem(last, "chain state does not match the newest entry"))
    return problems


@dataclass(frozen=True)
class FunctionProblem:
    function: str
    problem: str


_FUNCTION_SQL = (
    "SELECT p.oid::regprocedure::text, p.prosrc, coalesce(p.proconfig, '{}'::text[]),"
    " p.prosecdef, p.provolatile::text, l.lanname"
    " FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
    " JOIN pg_language l ON l.oid = p.prolang"
    " WHERE n.nspname = 'part11' ORDER BY 1"
)


def function_fingerprints(conn: psycopg.Connection) -> dict[str, str]:
    """SHA-256 of each core function's body, settings, security mode, volatility and language."""
    prints = {}
    for name, src, config, secdef, volatility, lang in conn.execute(_FUNCTION_SQL).fetchall():
        material = json.dumps([src, list(config), secdef, volatility, lang])
        prints[name] = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return prints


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
