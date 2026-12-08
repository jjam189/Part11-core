"""Part 11 core: audit trail, versioned records, identity and electronic signatures."""

from part11core.db import ChainProblem, apply_migrations, audit_chain_head, audited_transaction, verify_audit_chain
from part11core.errors import (
    AuditContextError,
    AuthenticationError,
    AuthorizationError,
    MigrationIntegrityError,
    ReauthenticationRequired,
    SignatureRejected,
)

__all__ = [
    "AuditContextError",
    "AuthenticationError",
    "AuthorizationError",
    "ChainProblem",
    "MigrationIntegrityError",
    "ReauthenticationRequired",
    "SignatureRejected",
    "apply_migrations",
    "audit_chain_head",
    "audited_transaction",
    "verify_audit_chain",
]

__version__ = "0.10.0"
