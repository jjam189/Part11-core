"""Part 11 core: audit trail, versioned records and (later) electronic signatures."""

from part11core.db import (
    AuditContextError,
    ChainProblem,
    apply_migrations,
    audit_chain_head,
    audited_transaction,
    verify_audit_chain,
)

__all__ = [
    "AuditContextError",
    "ChainProblem",
    "apply_migrations",
    "audit_chain_head",
    "audited_transaction",
    "verify_audit_chain",
]

__version__ = "0.1.0"
