"""Database helpers for the Part 11 core.

Every write to a regulated table must happen inside ``audited_transaction`` so that the
database triggers can attribute the change to a user and record the reason for it.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from typing import Iterator

import psycopg


class AuditContextError(ValueError):
    """Raised when a transaction is opened without a valid user attribution."""


@dataclass(frozen=True)
class ChainProblem:
    entry_id: int
    problem: str


@contextmanager
def audited_transaction(
    conn: psycopg.Connection, actor: str, reason: str | None = None
) -> Iterator[psycopg.Connection]:
    """Open a transaction attributed to ``actor`` with an optional reason for change.

    ``actor`` must be the authenticated user's stable identifier from the identity
    provider (for example, the OIDC ``sub`` or UPN), never a display name typed by a user.
    The settings are transaction-local, so they cannot leak into a later transaction on a
    pooled connection.
    """
    if actor is None or not actor.strip():
        raise AuditContextError("an authenticated actor is required")
    if conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
        # Nesting inside an open transaction would let the attribution outlive this block
        # and attach to later writes in the outer transaction.
        raise AuditContextError(
            "commit or roll back the open transaction before starting an audited one"
        )

    with conn.transaction():
        conn.execute("SELECT set_config('part11.actor', %s, true)", (actor.strip(),))
        conn.execute("SELECT set_config('part11.reason', %s, true)", ((reason or "").strip(),))
        yield conn


def verify_audit_chain(conn: psycopg.Connection) -> list[ChainProblem]:
    """Return every integrity problem in the audit chain. An empty list means intact."""
    rows = conn.execute("SELECT entry_id, problem FROM part11.verify_audit_chain()").fetchall()
    return [ChainProblem(entry_id=r[0], problem=r[1]) for r in rows]


def audit_chain_head(conn: psycopg.Connection) -> tuple[int, str] | None:
    """Return (entry_id, row_hash) of the newest audit entry, for external anchoring."""
    row = conn.execute("SELECT entry_id, row_hash FROM part11.audit_chain_head()").fetchone()
    return (row[0], row[1]) if row else None


def apply_migrations(conn: psycopg.Connection) -> list[str]:
    """Apply any unapplied migrations in filename order. Run as the schema owner only.

    Returns the names of the migrations applied in this call.
    """
    conn.execute(
        "CREATE TABLE IF NOT EXISTS public.part11_schema_migrations ("
        " name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
    )
    conn.commit()
    applied = {
        r[0] for r in conn.execute("SELECT name FROM public.part11_schema_migrations").fetchall()
    }

    migration_dir = resources.files("part11core") / "migrations"
    names = sorted(p.name for p in migration_dir.iterdir() if p.name.endswith(".sql"))

    newly_applied: list[str] = []
    for name in names:
        if name in applied:
            continue
        sql = (migration_dir / name).read_text(encoding="utf-8")
        with conn.transaction():
            conn.execute(sql)
            conn.execute("INSERT INTO public.part11_schema_migrations (name) VALUES (%s)", (name,))
        newly_applied.append(name)
    return newly_applied
