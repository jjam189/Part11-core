"""Database helpers for the Part 11 core.

Every write to a regulated table must happen inside ``audited_transaction`` so that the
database controls can attribute the change to a user and record the reason for it.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources

import psycopg
from psycopg.pq import TransactionStatus

from part11core.errors import AuditContextError, MigrationIntegrityError


@dataclass(frozen=True)
class ChainProblem:
    entry_id: int
    problem: str


@contextmanager
def audited_transaction(
    conn: psycopg.Connection, actor: str, reason: str | None = None
) -> Iterator[psycopg.Connection]:
    """Open a transaction attributed to ``actor`` with an optional reason for change.

    ``actor`` must be the authenticated user's stable identifier from a validated token,
    never a name typed by a user. The attribution is transaction-local, so it cannot leak
    into a later transaction on a pooled connection.
    """
    if actor is None or not actor.strip():
        raise AuditContextError("an authenticated actor is required")
    if len(actor.strip()) > 256 or _has_control_chars(actor):
        raise AuditContextError("actor identifier is too long or contains control characters")
    if reason is not None and reason.strip():
        if not 5 <= len(reason.strip()) <= 2000:
            raise AuditContextError("a reason for change must be 5 to 2000 characters")
        if _has_control_chars(reason):
            raise AuditContextError("a reason for change cannot contain control characters")
    if conn.info.transaction_status != TransactionStatus.IDLE:
        # Nesting inside an open transaction would let the attribution outlive this block
        # and attach to later writes in the outer transaction.
        raise AuditContextError(
            "commit or roll back the open transaction before starting an audited one"
        )

    with conn.transaction():
        # The transaction ID stamp lets the database refuse an attribution left over from an
        # earlier transaction or set for the whole session (CORE-AUD-002).
        conn.execute(
            "SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
            " set_config('part11.txid', txid_current()::text, true),"
            # An audited transaction holds the chain lock, which blocks every other writer;
            # abandon it after 30 idle seconds rather than block the system indefinitely.
            " set_config('idle_in_transaction_session_timeout', '30000', true)",
            (actor.strip(), (reason or "").strip()),
        )
        yield conn
        if conn.info.transaction_status == TransactionStatus.INERROR:
            # A database error was caught inside the block; PostgreSQL would turn the commit
            # into a silent rollback. Make the lost writes visible instead.
            raise AuditContextError("the transaction failed and was rolled back; nothing was saved")


def _has_control_chars(text: str) -> bool:
    """C0 and C1 control characters, matching PostgreSQL's [[:cntrl:]] class."""
    return any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in text)


def verify_audit_chain(conn: psycopg.Connection) -> list[ChainProblem]:
    """Return every integrity problem in the audit chain. An empty list means intact."""
    rows = conn.execute("SELECT entry_id, problem FROM part11.verify_audit_chain()").fetchall()
    return [ChainProblem(entry_id=r[0], problem=r[1]) for r in rows]


def audit_chain_head(conn: psycopg.Connection) -> tuple[int, str] | None:
    """Return (entry_id, row_hash) of the newest audit entry, for external anchoring."""
    row = conn.execute("SELECT entry_id, row_hash FROM part11.audit_chain_head()").fetchone()
    return (row[0], row[1]) if row else None


def _migration_files() -> list[tuple[str, str]]:
    """(name, sql) for every shipped migration, in apply order."""
    folder = resources.files("part11core") / "migrations"
    names = sorted(p.name for p in folder.iterdir() if p.name.endswith(".sql"))
    return [(n, (folder / n).read_text(encoding="utf-8")) for n in names]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _attribute_migration(conn: psycopg.Connection, name: str, reason: str) -> None:
    conn.execute(
        "SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
        " set_config('part11.txid', txid_current()::text, true)",
        (f"migration-runner:{name}", reason),
    )


def apply_migrations(conn: psycopg.Connection) -> list[str]:
    """Apply unapplied migrations in order, as the schema owner only.

    Each applied migration's SHA-256 is recorded. On every run, already-applied migrations
    are checked against the shipped files, and any mismatch stops the run: the database
    would otherwise be in a state that no validated version describes.

    Returns the names of the migrations applied in this call.
    """
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise RuntimeError("apply_migrations needs a connection with no open transaction")

    with conn.transaction():
        _attribute_migration(conn, "ledger", "Prepare the part11 migration ledger")
        conn.execute("CREATE SCHEMA IF NOT EXISTS part11")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS part11.schema_migration ("
            " name text PRIMARY KEY, sha256 text NOT NULL,"
            " applied_at timestamptz NOT NULL DEFAULT now())"
        )
        conn.execute("REVOKE ALL ON part11.schema_migration FROM PUBLIC")
        applied = dict(conn.execute("SELECT name, sha256 FROM part11.schema_migration").fetchall())

    shipped = _migration_files()
    unknown = sorted(set(applied) - {name for name, _ in shipped})
    if unknown:
        raise MigrationIntegrityError(
            f"this database was migrated by a newer or different version ({', '.join(unknown)})"
        )

    newly_applied: list[str] = []
    for name, sql in shipped:
        digest = _sha256(sql)
        if name in applied:
            if applied[name] != digest:
                raise MigrationIntegrityError(
                    f"migration {name} differs from the version applied to this database"
                )
            continue
        with conn.transaction():
            # Once DDL change control is installed (migration 005), every migration is DDL on
            # the core schema and must be attributed like any other change (CORE-SYS-008).
            _attribute_migration(conn, name, f"Apply migration {name} (sha256 {digest[:12]})")
            conn.execute(sql)
            conn.execute(
                "INSERT INTO part11.schema_migration (name, sha256) VALUES (%s, %s)", (name, digest)
            )
        newly_applied.append(name)
    return newly_applied
