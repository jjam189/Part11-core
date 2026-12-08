# part11-core

A reusable 21 CFR Part 11 foundation for GMP-adjacent tools, built on PostgreSQL and Python.
Controls are enforced in the database, so no application bug or future feature can bypass
them.

**Status:** increments 1 to 3 of 8 (audit trail, versioned records, identity, electronic
signatures). Not yet
validated; not for GMP use.

## What increments 1 to 3 provide

- **Audit trail.** Every insert, update and soft delete on a registered table writes an audit
  entry with user, server timestamp, old and new values, record version and reason for change.
- **Attribution and reasons.** Writes fail without an attributed user; changes and deletions
  fail without a reason.
- **Append-only.** The application role can only read the audit log, and triggers block
  update, delete and truncate for every user.
- **Hash chain.** Each entry stores the SHA-256 hash of the previous one.
  `verify_audit_chain()` detects altered, removed or reordered entries.
- **Versioned records.** No hard deletes; versions are set by the database.
- **Identity.** Requests are authenticated with access tokens from the client's identity
  provider (Microsoft Entra ID by default, Okta supported). The audit actor is the user's
  directory ID from the validated token, and app roles come from an explicit role mapping.
- **Electronic signatures.** Signatures bind a person, a meaning and an exact record version
  by content hash. Signing requires a login within the last 5 minutes, enforces separation
  of duties between Reviewed and Approved, and is itself written to the audit trail.

## Signing a record

```python
@app.post("/em-results/{rid}/signatures")
def sign(rid: str, body: SignRequest, user: Principal = Depends(part11.current_user)):
    return {"id": part11.sign(user, "public.em_result", rid, body.version, body.meaning)}
```

If the user's last login is older than 5 minutes, the API answers 401 with
`WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="300"`. The front
end then sends the user back to Entra ID with `prompt=login` and retries with the new token.
`record_signatures()` returns each signature with its 21 CFR 11.50 manifestation text and
whether it still applies to the record's current content.

## Entra ID setup per client

1. Register the API as an app in the client's tenant and set its Application ID URI (the
   token audience). Roles must be mapped explicitly; an empty role map grants nothing.
2. Define App Roles (for example `EM.Viewer`, `EM.Reviewer`, `EM.Approver`) and assign users
   or groups to them.
3. Add the optional claims `auth_time` and `name` to access tokens. Electronic signatures need
   both: the login time for re-authentication and the printed name for the manifestation.
   Set `requestedAccessTokenVersion` to 2 in the app manifest so tokens use the v2 issuer.
4. Configure the deployment:

```python
from part11core.identity import IdentityConfig, TokenValidator
from part11core.api import Part11

config = IdentityConfig.for_entra(
    tenant_id="<client tenant id>",
    audience="api://part11-em-trending",
    role_map={"EM.Viewer": "Viewer", "EM.Reviewer": "Reviewer", "EM.Approver": "Approver"},
)
part11 = Part11(validator=TokenValidator(config), dsn=APP_DSN)
```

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

1. Versioned records and hash-chained audit trail (done)
2. Identity provider sign-in and role mapping (done)
3. Electronic signatures with forced re-authentication and content hashing (done)
4. Workflow state machine and separation of duties
5. PDF and CSV exports with signatures and audit history
6. Terraform templates and installation checklist
7. Traceability matrix generation and validation package tooling
8. SDLC procedure
