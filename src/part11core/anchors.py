"""External anchoring of the audit chain (CORE-AUD-009).

The hash chain detects any edit that leaves later hashes untouched. Someone with full control
of the database could still edit an entry and recompute every hash after it. Anchoring closes
that gap: on a schedule, the newest entry's ID and hash are written to storage the database
administrator cannot change. Any later rewrite of anchored history no longer matches the
anchors.

Production anchors belong in write-once storage outside the database account (for example
S3 Object Lock in compliance mode, or Azure immutable blob storage), written by a job running
under a separate identity. ``JsonlAnchorStore`` is a local reference implementation for tests
and development only; an append-only file is not tamper-proof on its own.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

import psycopg

from part11core.db import ChainProblem, audit_chain_head


@dataclass(frozen=True)
class Anchor:
    entry_id: int
    row_hash: str
    anchored_at: str  # ISO 8601, UTC


class AnchorStore(Protocol):
    def append(self, anchor: Anchor) -> None: ...

    def load(self) -> list[Anchor]: ...


class JsonlAnchorStore:
    """Append-only JSON Lines file. For development and tests; not tamper-proof."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def append(self, anchor: Anchor) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(anchor), sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def load(self) -> list[Anchor]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as fh:
            return [Anchor(**json.loads(line)) for line in fh if line.strip()]


def create_anchor(conn: psycopg.Connection, store: AnchorStore) -> Anchor | None:
    """Anchor the current chain head. Returns None if the audit trail is still empty."""
    head = audit_chain_head(conn)
    if head is None:
        return None
    anchor = Anchor(
        entry_id=head[0],
        row_hash=head[1],
        anchored_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    store.append(anchor)
    return anchor


def verify_anchors(conn: psycopg.Connection, anchors: list[Anchor], recompute: bool = True) -> list[ChainProblem]:
    """Check every anchor against the database. An empty list means no anchored history changed."""
    problems: list[ChainProblem] = []
    if not anchors:
        return problems

    ids = sorted({a.entry_id for a in anchors})
    stored = dict(
        conn.execute(
            "SELECT id, row_hash FROM part11.audit_log WHERE id = ANY(%s)", (ids,)
        ).fetchall()
    )
    for a in anchors:
        if a.entry_id not in stored:
            problems.append(ChainProblem(a.entry_id, "anchored entry is missing from the audit trail"))
        elif stored[a.entry_id] != a.row_hash:
            problems.append(ChainProblem(a.entry_id, "anchored entry was rewritten after it was anchored"))

    # Recompute the chain in Python too: a superuser could edit an anchored entry's content
    # and swap the database's verifier or hash function so the edit looks clean.
    # Pass recompute=False only when the caller runs verify_chain_independently itself (as the
    # command-line tool does), to avoid reporting each chain problem twice.
    if recompute:
        from part11core.integrity import verify_chain_independently

        problems.extend(verify_chain_independently(conn))

    head = audit_chain_head(conn)
    newest_anchor = max(ids)
    if head is None or head[0] < newest_anchor:
        problems.append(
            ChainProblem(newest_anchor, "audit trail is shorter than the newest anchor (entries removed)")
        )
    return problems
