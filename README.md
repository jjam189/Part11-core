# part11-core

A reusable 21 CFR Part 11 foundation for GMP-adjacent tools, built on PostgreSQL and Python.
Controls are enforced in the database, so application code cannot bypass the database controls. A database
administrator can; against that threat the design aims for detection rather than
prevention, as described under "Verification" and in REQUIREMENTS.md, "Known limits".

**Status:** increments 1 to 3 of 8 (audit trail, versioned records, identity, electronic
signatures), plus the 0.4.0 to 0.7.0 audit and red-team hardening. **Not validated; not for GMP use.**
See [docs/PART11_MATRIX.md](docs/PART11_MATRIX.md) for the clause-by-clause status.

## What it provides

- **Audit trail.** Every insert, update and soft delete on a registered table writes an audit
  entry with user, server timestamp, old and new values, record version and reason for change.
- **Attribution and reasons.** Writes fail unless a user is attributed in the current
  transaction; changes and deletions fail without a reason of at least 5 characters.
- **Append-only.** The application role can only read the audit log. Triggers that fire in
  every session mode block update, delete and truncate while they are enabled.
- **Hash chain.** Each entry stores the SHA-256 hash of the previous one, with gapless IDs.
- **Versioned records.** No hard deletes; versions are set by the database.
- **Identity.** Requests are authenticated with delegated user access tokens from the
  client's identity provider (Microsoft Entra ID by default, Okta supported). The audit actor
  is the user's directory ID from the validated token, and app roles come from an explicit
  role mapping.
- **Electronic signatures.** Signatures bind a person, a meaning and an exact record version
  by content hash. Each signature requires its own fresh login, separation of duties between
  Reviewed and Approved holds even under simultaneous signing, and every signing is audited.

## Verification

Run these on a schedule and on demand (for example before an inspection). Each returns an
empty list when everything is intact.

| Check | What it detects |
| --- | --- |
| `verify_audit_chain(conn)` | Altered, removed, reordered or skipped audit entries (in the database). |
| `integrity.verify_chain_independently(conn)` | The same, recomputed in Python, so a replaced database verifier cannot hide anything. |
| `anchors.verify_anchors(conn, store.load())` | Any rewrite of history up to the most recent external anchor. |
| `review.verify_records(conn)` | Live data that differs from its audited state, unaudited rows, hard-deleted records, missing or forged signatures. |
| `review.verify_controls(conn)` | Missing or weakened triggers, foreign triggers, rules, excess privileges, unpinned functions, temporary-object rights, invalid settings. |
| `integrity.verify_function_integrity(conn)` | Any core database function replaced, altered, added or removed, against the manifest shipped in the package. |

Run all of them at once, for scheduling and alerting:

```bash
python -m part11core verify --dsn "$PART11_DSN" --anchors anchors.jsonl   # exit 0 clean, 1 problem, 2 check failed
python -m part11core anchor --dsn "$PART11_DSN" --anchors anchors.jsonl   # append the chain head
```

## DDL change control

Every schema change to a regulated table or the core schema must be made under a named user
and a reason, and is recorded in the audit trail; anything else is rolled back:

```python
with audited_transaction(conn, actor="dba@client.example", reason="CC-2026-031: add note column"):
    conn.execute("ALTER TABLE em_result ADD COLUMN note text")
```

The event triggers behind this need a superuser to install. If migrations run as a
non-superuser, `verify_controls` reports them missing until a superuser installs them.

After an approved schema change to a regulated table, record it in the audit trail with
`review.rebaseline_table(conn, table)` inside an audited transaction, with the change control
reference as the reason. After any migration change, regenerate the function manifest with
`scripts/build_manifest.py` and commit it with the migration.

## Signing a record

```python
@app.post("/em-results/{rid}/signatures")
def sign(rid: str, body: SignRequest, user: Principal = Depends(part11.current_user)):
    return {"id": part11.sign(user, "public.em_result", rid, body.version, body.meaning)}
```

If the user's last login is older than 5 minutes (plus the 60 second clock-skew allowance), the API answers 401 with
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

## Deployment requirements

The software controls assume a deployment that does its part. Each item below is checked in
client validation, and the first two are reported by `verify_deployment`.

- **Supported versions:** PostgreSQL 16 only (the shipped function manifest is tied to its
  catalog output) and Python 3.11 or later. Upgrades are supported from 0.6.0 onward.
- **Roles:** a dedicated NOLOGIN schema-owner role, assumed only through audited break-glass
  `SET ROLE`; a separate application login role in `part11_app`; a read-only identity for
  scheduled verification.
- **Installation privileges:** the migrations need the database owner (for revoking
  temporary-object rights) and a superuser once, to install the DDL change-control event
  triggers.
- **Database audit logging:** pgaudit or the cloud equivalent, shipped to storage the
  database administrators cannot change. This is the only control that detects a forgery by
  the schema owner (see REQUIREMENTS.md, Known limits).
- **Anchors:** a write-once store (S3 Object Lock or Azure immutable storage) written on a
  schedule by an identity with no database administration rights.
- **Scheduled verification:** `python -m part11core verify --anchors ...` at least daily,
  alerting on any non-zero exit status.
- **Backups:** physical backups with point-in-time recovery. A logical dump and restore into
  a new database breaks the registry's link to its tables.
- **Sessions:** audited transactions are abandoned after 30 idle seconds; callers should
  retry serialization failures and deadlocks (the API answers 503 with Retry-After).

## Error codes

Every control refuses with a SQLSTATE in the P1xxx range (see `part11core/errors.py`).

| Code | Meaning |
| --- | --- |
| P1101 | No user is attributed to the current transaction |
| P1102 | A reason for change is required |
| P1103 | Append-only object (audit trail, signatures, registry, ledger) |
| P1104 | A record cannot be created in a deleted state |
| P1105 | A deleted record cannot be changed |
| P1106 | A record ID cannot be changed |
| P1107 | Hard deletion or truncation of a regulated table |
| P1108 | Chain state missing; audited writes blocked |
| P1201 | Printed name required to sign |
| P1202 | Unknown signature meaning |
| P1203 | Re-authentication required to sign |
| P1204 | Not a registered regulated table |
| P1205 | Record not found |
| P1206 | A deleted record cannot be signed |
| P1207 | Record changed since it was displayed |
| P1208 | Separation of duties |
| P1209 | Already signed with this meaning |
| P1210 | Authentication already used for a signature |
| P1211 | Signature settings invalid; signing disabled |
| P1212 | Signatures only through sign_record |
| P1301 | Table registration refused |
| P1302 | Rebaseline refused |
| P1303 | Schema change would add a dependency on a non-core function |

## Running the tests

Tests need a PostgreSQL 16 server and a superuser connection: the suite creates databases and roles, installs the DDL change-control event triggers, and simulates superuser tampering.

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
