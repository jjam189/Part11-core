# part11-core

A reusable 21 CFR Part 11 foundation for GMP-adjacent tools, built on PostgreSQL and Python.
Controls are enforced in the database, so application code cannot bypass the database controls. A database
administrator can; against that threat the design aims for detection rather than
prevention, as described under "Verification" and in REQUIREMENTS.md, "Known limits".

**Status:** increments 1 to 3 of 8 (audit trail, versioned records, identity, electronic
signatures), plus the 0.4.0 to 0.8.0 audit and red-team hardening. **Not validated; not for GMP use.**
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
| `review.verify_controls(conn)` | Missing or weakened triggers; regulated tables that break the regulated-table rules (below); structure changed outside change control; renames; privileges beyond the allowlist (table, column, function, schema and default privileges, and the attributes of roles holding `part11_app`); unpinned or STRICT functions; configuration that differs from its audited state; invalid settings. |
| `integrity.verify_function_integrity(conn)` | Any core database function replaced, altered, added or removed, against the manifest shipped in the package. |

`verify_records` and `verify_controls` run only in READ COMMITTED (autocommit is simplest) and
refuse with P1401 otherwise: each locks one regulated table at a time and reads it with a fresh
snapshot, so an approved change that commits while verification waits is not misreported.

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

Change control also refuses some changes outright, even when attributed: renaming a
regulated table or moving it to another schema (the registered name is permanent), renaming a
schema that holds regulated tables, any change that would break the regulated-table rules, and
`CREATE INDEX CONCURRENTLY` or `DROP INDEX CONCURRENTLY` anywhere in the database (they cannot
run inside an attributed transaction; use the ordinary form inside an audited transaction).

The three event triggers behind this need a superuser to install. If migrations run as a
non-superuser, `verify_controls` reports them missing until a superuser installs them:

```sql
CREATE EVENT TRIGGER part11_ddl_start_control ON ddl_command_start EXECUTE FUNCTION part11.ddl_start_control();
CREATE EVENT TRIGGER part11_ddl_change_control ON ddl_command_end EXECUTE FUNCTION part11.ddl_change_control();
CREATE EVENT TRIGGER part11_ddl_drop_control ON sql_drop EXECUTE FUNCTION part11.ddl_drop_control();
ALTER EVENT TRIGGER part11_ddl_start_control ENABLE ALWAYS;
ALTER EVENT TRIGGER part11_ddl_change_control ENABLE ALWAYS;
ALTER EVENT TRIGGER part11_ddl_drop_control ENABLE ALWAYS;
```

After an approved schema change to a regulated table, record it in the audit trail with
`review.rebaseline_table(conn, table)` inside an audited transaction, with the change control
reference as the reason. After any migration change, regenerate the function manifest with
`scripts/build_manifest.py` and commit it with the migration.

## Regulated-table rules

A table can be registered, and stay registered, only if every part of it can be audited
exactly and changed only under change control (CORE-REC-005, CORE-SYS-010). The same rules are
applied at registration, to every schema change, and by `verify_controls`:

- An ordinary, logged, non-temporary heap table, outside the core schema, empty when
  registered, with no inheritance, partitioning, row level security or policies.
- Required columns: `id` (uuid, smallint, integer, bigint, text or varchar with a deterministic
  collation) as the single-column primary key, `version integer NOT NULL` and
  `is_deleted boolean NOT NULL`. Record IDs are 1 to 256 characters with no unsafe characters.
- Column types only from this list: boolean, smallint, integer, bigint, numeric, text,
  varchar, date, timestamp, timestamptz, uuid and jsonb. Arrays, json, floating point, money,
  domains, enums and other user-defined types are refused, because they are recorded lossily
  or can change outside change control. Use numeric for measured values.
- Constraints, defaults, generated columns, indexes and their expressions may use only
  built-in functions, operators, types, collations and operator classes. Volatile functions are
  limited to `nextval`, `gen_random_uuid`, `random`, `clock_timestamp` and `timeofday`, and
  functions that run arbitrary SQL (`query_to_xml` and similar) are refused.
- No triggers other than the core's own, and no rewrite rules.

## Signing a record

```python
@app.post("/em-results/{rid}/signatures")
def sign(rid: str, body: SignRequest, user: Principal = Depends(part11.current_user)):
    return {"id": part11.sign(user, "public.em_result", rid, body.version, body.meaning)}
```

The default re-authentication window is 300 seconds, with a 60-second allowance for clock
differences, so a login up to 360 seconds old is accepted and an older one is refused. The API
then answers 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication",
error_description="re-authentication within 300 seconds is required to sign", max_age="300"`.
The front end sends the user back to Entra ID with `prompt=login` and retries with the new
token.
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

# Once, as the schema owner. Registration is an attributed change, made before any data
# is written to the table:
with psycopg.connect(OWNER_DSN, autocommit=True) as owner:
    apply_migrations(owner)
    with audited_transaction(owner, actor="dba@client.example",
                             reason="CC-2026-001: register the EM results table"):
        owner.execute("""
            CREATE TABLE em_result (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                location text NOT NULL,
                cfu integer NOT NULL,
                version integer NOT NULL DEFAULT 1,
                is_deleted boolean NOT NULL DEFAULT false
            )""")
        owner.execute("SELECT part11.register_table('em_result')")

# In the application, connected as a member of part11_app:
with psycopg.connect(APP_DSN, autocommit=True) as conn:
    with audited_transaction(conn, actor=user_id, reason="Corrected plate count"):
        conn.execute("UPDATE em_result SET cfu = 3 WHERE id = %s", (record_id,))
    assert verify_audit_chain(conn) == []
```

## Deployment requirements

The software controls assume a deployment that does its part. Each item below is checked in
client validation. `verify_deployment` reports two of them from inside the database (a
superuser schema owner, and a schema owner that can log in); `verify_controls` reports the
privilege items; the rest can be checked only outside the database.

- **Supported versions:** PostgreSQL 16 only (the shipped function manifest is tied to its
  catalog output) and Python 3.11 or later. Upgrades are supported from 0.7.0 onward; an
  earlier installation is reinstalled, not upgraded.
- **Roles:** a dedicated NOLOGIN schema-owner role, assumed only through audited break-glass
  `SET ROLE`; a separate application login role in `part11_app` that is not a superuser, cannot
  create roles and does not bypass row security; a read-only identity for scheduled
  verification. Grant `part11_app` USAGE on every schema that holds regulated tables (the
  `public` schema already has it).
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
  retry serialization failures and deadlocks (the API answers 503 with Retry-After, both for
  signing and for audited writes). Every audited write takes one global lock until its
  transaction ends, so keep transactions short: about 0.26 ms per audited row was measured on
  the test server (16,000 rows in 4.2 s), and a rebaseline holds that lock for its whole run.
  Schema changes that touch two regulated tables can deadlock with writers; PostgreSQL detects
  this within a second and the retried write succeeds.

## Error codes

Every refusal raised by a core function or trigger uses a SQLSTATE in the P1xxx range (see
`part11core/errors.py`). Table constraints back these checks up and are not expected to fire.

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
| P1109 | Record ID must be 1 to 256 characters with no unsafe characters |
| P1110 | Reason for change must be 5 to 2000 characters with no unsafe characters |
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
| P1213 | Signer username or comment too long or contains unsafe characters |
| P1301 | Table registration refused |
| P1302 | Rebaseline refused |
| P1303 | Schema change would break the regulated-table rules, or rename a regulated table or its schema |
| P1304 | Configuration keys cannot be renamed in place |
| P1305 | CREATE or DROP INDEX CONCURRENTLY refused |
| P1401 | Verification must run in READ COMMITTED |

"Unsafe characters" are control characters (a line feed is allowed in signature comments) and
the invisible or bidirectional formatting characters U+061C, U+180E, U+200B, U+200E, U+200F,
U+2028 to U+202E, U+2060 to U+2064, U+2066 to U+206F, U+FEFF and U+FFF9 to U+FFFB, which
could make recorded text display as something else.

## Running the tests

Tests need a PostgreSQL 16 server and a superuser connection: the suite creates databases and roles, installs the DDL change-control event triggers, and simulates superuser tampering.

```bash
pip install -e ".[test]"
export PART11_TEST_DSN="host=localhost port=5432 user=postgres password=postgres dbname=postgres"
pytest --trace-out ../evidence/traceability.csv   # keep evidence outside the source tree
```

The trace file maps each requirement in [REQUIREMENTS.md](REQUIREMENTS.md) to the tests that
provide its evidence and their results. Its header records when and from what it was produced:
version, git commit, whether the working tree was clean, Python, PostgreSQL, platform and
dependency versions.

## Build order

1. Versioned records and hash-chained audit trail (done)
2. Identity provider sign-in and role mapping (done)
3. Electronic signatures with forced re-authentication and content hashing (done)
4. Workflow state machine and separation of duties
5. PDF and CSV exports with signatures and audit history
6. Terraform templates and installation checklist
7. Traceability matrix generation and validation package tooling
8. SDLC procedure
