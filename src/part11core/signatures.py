"""Electronic signatures (21 CFR 11.50, 11.70, 11.100, 11.200).

A signature binds one person, one meaning (for example Reviewed or Approved) and one exact
record version, identified by a SHA-256 hash of the record's content. Signing requires a
fresh interactive authentication at the identity provider: the signer re-enters their
credentials, so both signature components are supplied at the moment of signing.

The database is the single authority for the signing rules (re-authentication window,
version check, separation of duties). This module checks only what the database cannot see:
the signer's app role and the presence of a printed name in the token.

Before go-live, each client must send FDA its letter certifying that its electronic
signatures are the legally binding equivalent of handwritten signatures (21 CFR 11.100(c)).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

import psycopg

from part11core import errors
from part11core.db import audited_transaction, is_safe_text
from part11core.errors import ReauthenticationRequired, RetryableError, SignatureRejected
from part11core.identity import AuthorizationError, Principal, require_role

# Which app role may sign with which meaning. Override per client as needed.
DEFAULT_SIGNING_ROLES: Mapping[str, tuple[str, ...]] = {
    "REVIEWED": ("Reviewer",),
    "APPROVED": ("Approver",),
}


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


# Transient conditions: retrying the same request can succeed
_TRANSIENT = (psycopg.errors.SerializationFailure, psycopg.errors.DeadlockDetected,
              psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled)


def sign_record(
    conn: psycopg.Connection,
    signer: Principal,
    table: str,
    record_id: str,
    expected_version: int,
    meaning: str,
    comment: str | None = None,
    signing_roles: Mapping[str, tuple[str, ...]] = DEFAULT_SIGNING_ROLES,
) -> str:
    """Sign a record version and return the signature ID.

    ``expected_version`` is the version the signer was shown. If the record has changed
    since, the signature is refused so nobody signs content they did not see.
    """
    roles = signing_roles.get(meaning)
    if not roles:
        raise AuthorizationError(f"no role is configured to sign as {meaning}")
    require_role(signer, *roles)
    if signer.printed_name is None:
        raise SignatureRejected("the token carries no name claim; a printed name is required to sign")
    # Validate here what the database would otherwise refuse with a raw error (CORE-SIG-012)
    if not isinstance(expected_version, int) or isinstance(expected_version, bool) \
            or not 1 <= expected_version <= 2**31 - 1:
        raise SignatureRejected("the record version must be a positive integer")
    # The same rules the database applies, so nothing the database would store as a record
    # can be unsignable here, and nothing refused here reaches the database as a raw error
    record_id = str(record_id)
    if not 1 <= len(record_id) <= 256 or not is_safe_text(record_id):
        raise SignatureRejected("the record ID is empty, too long or contains control characters or other unsafe characters")
    for label, value, limit, newline in (("printed name", signer.printed_name, 256, False),
                                         ("username", signer.username, 256, False),
                                         ("comment", comment or "", 2000, True)):
        if len(value) > limit:
            raise SignatureRejected(f"the {label} exceeds {limit} characters")
        if not is_safe_text(value, allow_newline=newline):
            raise SignatureRejected(f"the {label} contains control characters or other unsafe characters")

    auth_time = (
        datetime.fromtimestamp(signer.auth_time, tz=timezone.utc) if signer.auth_time else None
    )
    window = None
    try:
        with audited_transaction(conn, signer.actor, reason=f"Electronic signature: {meaning}"):
            # Read as text so a corrupted setting cannot crash here; the database refuses
            # to sign with invalid settings (P1211) and that refusal is what callers see.
            setting = conn.execute(
                "SELECT value FROM part11.setting WHERE key = 'signature_reauth_seconds'"
            ).fetchone()
            window = int(setting[0]) if setting and setting[0].strip().isdigit() else None
            row = conn.execute(
                "SELECT part11.sign_record(%s::regclass, %s, %s, %s, %s, %s, %s, %s)",
                (table, str(record_id), expected_version, meaning, signer.printed_name,
                 signer.username, auth_time, comment),
            ).fetchone()
    except psycopg.Error as exc:
        if exc.sqlstate in (errors.REAUTH_REQUIRED, errors.AUTHENTICATION_REUSED):
            raise ReauthenticationRequired(window or 0) from None
        # Control refusals, constraint violations (23), invalid input (22) and unknown objects
        # or functions (42) are refusals of this signature. A missing privilege (42501) is a
        # deployment fault, not a refusal, and is raised as the error it is.
        sqlstate = exc.sqlstate or ""
        if errors.is_control_error(sqlstate) or (
            sqlstate[:2] in ("22", "23", "42") and sqlstate != "42501"
        ):
            raise SignatureRejected(exc.diag.message_primary or str(exc)) from None
        if isinstance(exc, _TRANSIENT):
            raise RetryableError("the signature conflicted with a concurrent change; retry") from None
        raise
    if row is None or row[0] is None:  # never report a signature that was not created
        raise SignatureRejected("the signing function returned no signature")
    return str(row[0])


def record_signatures(conn: psycopg.Connection, table: str, record_id: str) -> list[Signature]:
    """Every signature on a record, oldest first, with whether each still applies and verifies."""
    rows = conn.cursor(binary=True).execute(  # binary: independent of the session DateStyle

        "SELECT signature_id, record_version, meaning, meaning_display, signer_actor,"
        " signer_name, signer_username, comment, signed_at, applies_to_current, verified"
        " FROM part11.record_signatures(%s::regclass, %s)",
        (table, str(record_id)),
    ).fetchall()
    return [
        Signature(str(r[0]), r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10])
        for r in rows
    ]
