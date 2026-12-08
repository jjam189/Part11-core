"""Database helpers for the Part 11 core.

Every write to a regulated table must happen inside ``audited_transaction`` so that the
database controls can attribute the change to a user and record the reason for it.
"""

from __future__ import annotations

import contextvars
import hashlib
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources

import psycopg
from psycopg.pq import PipelineStatus, TransactionStatus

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
    if len(actor.strip()) > 256 or not is_safe_text(actor):
        raise AuditContextError("actor identifier is too long or contains control characters or other unsafe characters")
    if reason is not None and reason.strip():
        if not 5 <= len(reason.strip()) <= 2000:
            raise AuditContextError("a reason for change must be 5 to 2000 characters")
        if not is_safe_text(reason):
            raise AuditContextError("a reason for change cannot contain control characters or other unsafe characters")
    if conn.info.transaction_status != TransactionStatus.IDLE:
        # Nesting inside an open transaction would let the attribution outlive this block
        # and attach to later writes in the outer transaction.
        raise AuditContextError(
            "commit or roll back the open transaction before starting an audited one"
        )
    if conn.pgconn.pipeline_status != PipelineStatus.OFF:
        # In pipeline mode results arrive later, so the end of the block could not confirm
        # what was saved
        raise AuditContextError("audited transactions cannot run in pipeline mode")
    if _audited_open.get():
        # A second audited transaction opened while one is still open (on another connection,
        # in the same request) would wait for the audit-trail lock its own caller holds
        raise AuditContextError(
            "another audited transaction is already open in this context; finish it first"
        )

    token = _audited_open.set(True)
    try:
        yield from _audited_block(conn, actor, reason)
    finally:
        _audited_open.reset(token)


# Whether an audited transaction is open in the current thread or task
_audited_open: contextvars.ContextVar[bool] = contextvars.ContextVar("part11_audited_open", default=False)


def _audited_block(conn: psycopg.Connection, actor: str, reason: str | None) -> Iterator[psycopg.Connection]:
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
        # An audited transaction holds the audit-trail lock, so it waits at most 30 seconds for
        # any lock unless the caller set a limit; a lock it cannot get ends it with an error
        # (503 in the API) instead of stalling every writer
        conn.execute("SELECT set_config('lock_timeout', '30s', true)"
                     " WHERE current_setting('lock_timeout') IN ('0', '0ms')")
        # Take the audit-trail lock before anything else, so concurrent audited transactions
        # queue for it instead of deadlocking over records and tables (CORE-AUD-006)
        try:
            conn.execute(_LOCK_CHAIN_SQL)
        except psycopg.errors.UndefinedFunction as exc:
            raise MigrationIntegrityError(
                "the database has not been migrated to this version; apply the migrations"
                " before starting the application"
            ) from exc
        try:
            yield conn
        except psycopg.Rollback:
            # psycopg would roll back and report nothing: the caller must know nothing was saved
            raise AuditContextError("the audited transaction was rolled back; nothing was saved") from None
        status = conn.info.transaction_status
        if status == TransactionStatus.INERROR:
            # A database error was caught inside the block; PostgreSQL would turn the commit
            # into a silent rollback. Make the lost writes visible instead.
            raise AuditContextError("the transaction failed and was rolled back; nothing was saved")
        ended = AuditContextError(
            "the audited transaction was ended inside the block (COMMIT or ROLLBACK sent as SQL);"
            " its outcome cannot be confirmed"
        )
        if status != TransactionStatus.INTRANS:
            raise ended
        # A ROLLBACK or COMMIT AND CHAIN, or a ROLLBACK followed by another statement, leaves a
        # new transaction open: the attribution belongs only to the transaction it was set in.
        same = conn.execute(
            "SELECT current_setting('part11.txid', true) = txid_current()::text"
        ).fetchone()[0]
        if not same:
            raise ended


# The same characters part11.is_safe_text refuses in the database: control characters, and
# invisible or bidirectional formatting characters that could make recorded text display as
# something else. Keep the two definitions identical (a test compares them).
UNSAFE_TEXT_PATTERN = (
    "[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    "\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e00ff\U000e01f0-\U000e0fff]"
)
_UNSAFE_TEXT = re.compile(UNSAFE_TEXT_PATTERN)


def is_safe_text(text: str, allow_newline: bool = False) -> bool:
    """True if ``text`` can be stored and displayed exactly (CORE-AUD-003, CORE-SIG-012).

    Refuses NUL and other control characters (a line feed only where ``allow_newline``),
    invisible and bidirectional formatting characters, and unpaired surrogates, which cannot
    be encoded at all.
    """
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return False
    if allow_newline:
        text = text.replace("\n", "")
    return _UNSAFE_TEXT.search(text) is None


def _has_control_chars(text: str) -> bool:
    """Kept for compatibility; use ``is_safe_text``."""
    return not is_safe_text(text)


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


# The statement that takes the audit-trail lock at the start of an audited transaction. Tests
# that write to a database installed by a version before 0.9.0 (before migration 009 created
# part11.lock_chain) replace it for that phase only.
_LOCK_CHAIN_SQL = "SELECT part11.lock_chain()"

UPGRADE_FLOOR = "007_config_and_dependencies.sql"
SUPPORTED_POSTGRES_MAJOR = 16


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
    # Upgrades are supported from 0.7.0 (migration 007) onward; an earlier installation is
    # reinstalled, not upgraded (REQUIREMENTS, Known limits)
    if applied and UPGRADE_FLOOR not in applied:
        raise MigrationIntegrityError(
            "this database was installed by a version before 0.7.0; upgrades are supported from 0.7.0 onward"
        )
    major = conn.execute("SELECT current_setting('server_version_num')::int / 10000").fetchone()[0]
    if major != SUPPORTED_POSTGRES_MAJOR:
        raise MigrationIntegrityError(
            f"PostgreSQL {SUPPORTED_POSTGRES_MAJOR} is required (the server is version {major})"
        )
    encoding = conn.execute(
        "SELECT pg_encoding_to_char(encoding) FROM pg_database WHERE datname = current_database()"
    ).fetchone()[0]
    if encoding != "UTF8":
        # In another encoding the database refuses or reinterprets text the library accepts,
        # so the two would no longer apply the same character rules (CORE-AUD-003)
        raise MigrationIntegrityError(f"the database must use UTF8 encoding (it uses {encoding})")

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
