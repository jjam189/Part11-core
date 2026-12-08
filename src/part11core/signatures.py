"""Electronic signatures (21 CFR 11.50, 11.70, 11.100, 11.200).

A signature binds one person, one meaning (for example Reviewed or Approved) and one exact
record version, identified by a SHA-256 hash of the record's content. Signing requires a
fresh interactive authentication at the identity provider: the signer re-enters their
credentials, so both signature components are supplied at the moment of signing.

Before go-live, each client must send FDA its letter certifying that its electronic
signatures are the legally binding equivalent of handwritten signatures (21 CFR 11.100(c)).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

import psycopg

from part11core.db import audited_transaction
from part11core.identity import AuthorizationError, Principal, require_role

REAUTH_SECONDS = 300

# Which app role may sign with which meaning. Override per client as needed.
DEFAULT_SIGNING_ROLES: Mapping[str, tuple[str, ...]] = {
    "REVIEWED": ("Reviewer",),
    "APPROVED": ("Approver",),
}


class ReauthenticationRequired(Exception):
    """The signer must authenticate again at the identity provider before signing."""

    def __init__(self, max_age: int = REAUTH_SECONDS):
        super().__init__(f"re-authentication within {max_age} seconds is required to sign")
        self.max_age = max_age


class SignatureRejected(Exception):
    """The database refused the signature (record changed, separation of duties, and so on)."""


@dataclass(frozen=True)
class Signature:
    signature_id: str
    record_version: int
    meaning: str
    meaning_display: str
    signer_actor: str
    signer_name: str
    signer_username: str
    comment: str | None
    signed_at: datetime
    applies_to_current: bool
    verified: bool

    def manifestation(self) -> str:
        """The human-readable signature required by 21 CFR 11.50."""
        when = self.signed_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        who = self.signer_name
        if self.signer_username and self.signer_username != self.signer_name:
            who = f"{who} ({self.signer_username})"
        return f"Electronically signed by {who} on {when}. Meaning: {self.meaning_display}."


def sign_record(
    conn: psycopg.Connection,
    signer: Principal,
    table: str,
    record_id: str,
    expected_version: int,
    meaning: str,
    comment: str | None = None,
    signing_roles: Mapping[str, tuple[str, ...]] = DEFAULT_SIGNING_ROLES,
    reauth_seconds: int = REAUTH_SECONDS,
) -> str:
    """Sign a record version and return the signature ID.

    ``expected_version`` is the version the signer was shown. If the record has changed
    since, the signature is refused so nobody signs content they did not see.
    """
    roles = signing_roles.get(meaning)
    if not roles:
        raise AuthorizationError(f"no role is configured to sign as {meaning}")
    require_role(signer, *roles)

    if not signer.authenticated_within(reauth_seconds) or signer.auth_time is None:
        raise ReauthenticationRequired(reauth_seconds)

    auth_time = datetime.fromtimestamp(signer.auth_time, tz=timezone.utc)
    try:
        with audited_transaction(conn, signer.actor, reason=f"Electronic signature: {meaning}"):
            row = conn.execute(
                "SELECT part11.sign_record(%s::regclass, %s, %s, %s, %s, %s, %s, %s)",
                (
                    table,
                    str(record_id),
                    expected_version,
                    meaning,
                    signer.display_name,
                    signer.username,
                    auth_time,
                    comment,
                ),
            ).fetchone()
    except psycopg.Error as exc:
        if exc.sqlstate == "P1203":
            raise ReauthenticationRequired(reauth_seconds) from None
        if exc.sqlstate and exc.sqlstate.startswith("P1"):
            raise SignatureRejected(exc.diag.message_primary or str(exc)) from None
        raise
    return str(row[0])


def record_signatures(conn: psycopg.Connection, table: str, record_id: str) -> list[Signature]:
    rows = conn.execute(
        "SELECT signature_id, record_version, meaning, meaning_display, signer_actor,"
        " signer_name, signer_username, comment, signed_at, applies_to_current, verified"
        " FROM part11.record_signatures(%s::regclass, %s)",
        (table, str(record_id)),
    ).fetchall()
    return [
        Signature(
            signature_id=str(r[0]),
            record_version=r[1],
            meaning=r[2],
            meaning_display=r[3],
            signer_actor=r[4],
            signer_name=r[5],
            signer_username=r[6],
            comment=r[7],
            signed_at=r[8],
            applies_to_current=r[9],
            verified=r[10],
        )
        for r in rows
    ]
