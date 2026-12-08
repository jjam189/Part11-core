# part11-core

A reusable 21 CFR Part 11 foundation for GMP-adjacent tools, built on PostgreSQL and Python.
Controls are enforced in the database, so no application bug or future feature can bypass
them.

**Status:** increment 1 of 8 (versioned records and the hash-chained audit trail). Not yet
validated; not for GMP use.

## What increment 1 provides

- **Audit trail.** Every insert, update and soft delete on a registered table writes an audit
  entry with user, server timestamp, old and new values, record version and reason for change.
- **Attribution and reasons.** Writes fail without an attributed user; changes and deletions
  fail without a reason.
- **Append-only.** The application role can only read the audit log, and triggers block
  update, delete and truncate for every user.
- **Hash chain.** Each entry stores the SHA-256 hash of the previous one.
  `verify_audit_chain()` detects altered, removed or reordered entries.
- **Versioned records.** No hard deletes; versions are set by the database.

## Usage

```python
import psycopg
from part11core import apply_migrations, audited_transaction, verify_audit_chain

# Once, as the schema owner:
with psycopg.connect(OWNER_DSN) as owner:
    apply_migrations(owner)
    owner.execute("""
        CREATE TABLE em_result (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            location text NOT NULL,
            cfu integer NOT NULL,
            version integer NOT NULL DEFAULT 1,
            is_deleted boolean NOT NULL DEFAULT false
        );
        SELECT part11.register_table('em_result');
    """)

# In the application, connected as a member of part11_app:
with psycopg.connect(APP_DSN) as conn:
    with audited_transaction(conn, actor=user_id, reason="Corrected plate count"):
        conn.execute("UPDATE em_result SET cfu = 3 WHERE id = %s", (record_id,))
    assert verify_audit_chain(conn) == []
```

## Running the tests

Tests need a PostgreSQL 16 server where the test user can create databases and roles.

```bash
pip install -e ".[test]"
export PART11_TEST_DSN="host=localhost port=5432 user=postgres password=postgres dbname=postgres"
pytest --trace-out traceability.csv
```

`traceability.csv` maps each requirement in [REQUIREMENTS.md](REQUIREMENTS.md) to the tests
that provide its evidence and their results.

## Build order

1. Versioned records and hash-chained audit trail (this increment)
2. Identity provider sign-in and role mapping
3. Electronic signatures with forced re-authentication and content hashing
4. Workflow state machine and separation of duties
5. PDF and CSV exports with signatures and audit history
6. Terraform templates and installation checklist
7. Traceability matrix generation and validation package tooling
8. SDLC procedure
