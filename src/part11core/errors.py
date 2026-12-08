"""Exceptions and the SQLSTATE codes raised by the database controls.

Every refusal raised by a core function or trigger uses a code in the P1xxx range, so callers
can tell a compliance refusal from an ordinary database error without parsing messages.
Constraints on the audit trail, signatures and regulated records back these checks up and are
not expected to fire. Invalid signature meanings and separation-of-duties rules are refused by
ordinary check and foreign key constraints (23514, 23503); an invalid setting is accepted but
disables signing (P1211) and is reported by the control check.
"""

from __future__ import annotations

# Audit trail and versioned records
NO_ACTOR = "P1101"
REASON_REQUIRED = "P1102"
APPEND_ONLY = "P1103"
CREATED_DELETED = "P1104"
RECORD_DELETED = "P1105"
ID_CHANGED = "P1106"
HARD_DELETE = "P1107"
CHAIN_STATE_MISSING = "P1108"
RECORD_ID_INVALID = "P1109"
REASON_INVALID = "P1110"
JSONB_NULL = "P1111"
CHAIN_STATE_GUARD = "P1112"

# Electronic signatures
PRINTED_NAME_REQUIRED = "P1201"
UNKNOWN_MEANING = "P1202"
REAUTH_REQUIRED = "P1203"
NOT_REGULATED = "P1204"
RECORD_NOT_FOUND = "P1205"
SIGN_DELETED = "P1206"
VERSION_CHANGED = "P1207"
SEPARATION_OF_DUTIES = "P1208"
ALREADY_SIGNED = "P1209"
AUTHENTICATION_REUSED = "P1210"
SIGNING_DISABLED = "P1211"
SIGNATURE_INSERT_GUARD = "P1212"
SIGNATURE_FIELD_INVALID = "P1213"

# Registration and schema maintenance
REGISTRATION_REFUSED = "P1301"
REBASELINE_REFUSED = "P1302"
REGULATED_TABLE_RULES = "P1303"
NON_CORE_DEPENDENCY = REGULATED_TABLE_RULES  # name used before 0.8.0
CONFIG_KEY_RENAME = "P1304"
CONCURRENT_INDEX = "P1305"
REGISTRATION_ISOLATION = "P1306"
VALUE_CHANGE = "P1307"
VERIFY_ROLE_MISSING = "P1308"
BUILTINS_CHANGED = "P1309"
DATABASE_ENCODING = "P1310"

# Verification
VERIFY_ISOLATION = "P1401"


def is_control_error(sqlstate: str | None) -> bool:
    """True if a database error came from one of the core's compliance controls."""
    return bool(sqlstate) and sqlstate.startswith("P1")


class AuditContextError(ValueError):
    """A transaction was opened without a valid user attribution, or nested unsafely."""


class MigrationIntegrityError(RuntimeError):
    """An applied migration no longer matches the file shipped with this version."""


class AuthenticationError(Exception):
    """The token is missing, invalid, expired, or not issued for this deployment."""


class AuthorizationError(Exception):
    """The user is authenticated but lacks the role the action requires."""


class ReauthenticationRequired(Exception):
    """The signer must authenticate again at the identity provider before signing."""

    def __init__(self, max_age: int):
        super().__init__(f"re-authentication within {max_age} seconds is required to sign")
        self.max_age = max_age


class SignatureRejected(Exception):
    """A control refused the signature (record changed, separation of duties, and so on)."""


class RetryableError(Exception):
    """A transient conflict (serialization failure or deadlock); the caller should retry."""
