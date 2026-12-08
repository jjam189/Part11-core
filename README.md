# part11-core

A reusable 21 CFR Part 11 foundation for GMP-adjacent tools, built on PostgreSQL and Python.
Controls are enforced in the database, so application code cannot bypass the database controls. A database
administrator can; against that threat the design aims for detection rather than
prevention, as described under "Verification" and in REQUIREMENTS.md, "Known limits".

**Status:** increments 1 to 3 of 8 (audit trail, versioned records, identity, electronic
signatures), plus the 0.4.0 to 0.10.0 audit and red-team hardening. **Not validated; not for GMP use.**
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
| `review.verify_records(conn)` | Live data that differs from its audited state, unaudited rows, hard-deleted records, and signatures that do not match their audit entries or the audited record content. (A signature the schema owner writes together with a consistent audit entry is not detectable inside the database; see REQUIREMENTS.md, Known limits.) |
| `review.verify_controls(conn)` | Missing or weakened triggers; regulated tables that break the regulated-table rules (below); structure changed outside change control; renames; cached catalog flags that no longer match the catalog; built-in functions, operators, casts or types that differ from their audited baseline (while they do, the rules are not checked and that is reported); foreign keys with dangling references; defaults that start sessions in replication mode; signatures whose meaning is no longer configured; privileges beyond the allowlist (table, column, function, schema and default privileges, and the attributes of roles holding `part11_app`); unpinned or STRICT functions; configuration that differs from its audited state; invalid settings. |
| `integrity.verify_function_integrity(conn)` | Any core database function replaced, altered, added or removed, against the manifest shipped in the package. |
| `integrity.verify_migration_ledger(conn)` | A migration ledger that does not match the migrations shipped with this version. |

`verify_records` and `verify_controls` run only in READ COMMITTED and refuse with P1401
otherwise. Use an autocommit connection: the library then checks each regulated table in its
own statement, so verification holds at most one table lock at a time and cannot deadlock with
a schema change, and each table is read with a fresh snapshot, so an approved change that
commits while verification waits is not misreported. The database-wide control checks run
last, so a change made during the run is reported by that run.

Schedule verification under a login role that is a member of `part11_verify`, which migration
009 creates. It can read the core tables and run the verification functions, and nothing
else.

Run all of them at once, for scheduling and alerting:

```bash
python -m part11core verify --dsn "$PART11_DSN" --anchors anchors.jsonl   # exit 0 clean, 1 problem, 2 check failed
python -m part11core anchor --dsn "$PART11_DSN" --anchors anchors.jsonl   # append the chain head
```

`verify` waits at most 30 seconds for any lock, 15 minutes for any one database statement
(each regulated table is checked in its own statement) and 60 minutes for the whole run
(`--lock-timeout`, `--statement-timeout`, `--deadline`), and its connection uses a connect
timeout and TCP keepalives, so a stalled network or proxy cannot keep it waiting. A check that
cannot finish, or an option it cannot use, exits with status 2. It sets its own isolation
level, so the database's default does not matter.

## DDL change control

Every schema change to a regulated table or the core schema must be made under a named user
and a reason, and is recorded in the audit trail; anything else is rolled back:

```python
with audited_transaction(conn, actor="dba@client.example", reason="CC-2026-031: add note column"):
    conn.execute("ALTER TABLE em_result ADD COLUMN note text")
```

Change control also refuses some changes outright, even when attributed:

- renaming a regulated table or moving it to another schema (the registered name is
  permanent), or renaming a schema that holds regulated tables;
- dropping a regulated table, or dropping or disabling one of its core triggers (its records
  must be retained);
- any change that would break the regulated-table rules, including a command aimed at another
  object that would make a regulated table part of inheritance, partitioning or an extension;
- any change that would alter recorded values, such as a column type change or `USING`
  rewrite that changes how a stored value reads (P1307). Widening a column (integer to bigint,
  a longer varchar) is allowed. To change values, add a new column, copy the values with
  audited updates, then drop the old column;
- `CREATE INDEX CONCURRENTLY` or `DROP INDEX CONCURRENTLY` anywhere in the database (they cannot
  run inside an attributed transaction; use the ordinary form inside an audited transaction).
  Only the command itself counts: the word in a comment, a quoted name or a string is ignored.

Columns of a regulated table cannot be renamed (P1303): add a new column, copy the values
with audited updates, and drop the old one. While the built-in functions and operators differ
from their audited baseline, schema changes to regulated tables are refused (P1309). No
default operator class for a built-in type may be added while regulated tables exist.

Schema changes in `pg_catalog`, to the core schema itself, to statistics objects on regulated
tables and to sequences that feed a regulated table's defaults (owned by it or not) need
attribution and are audited in the same way. In a database that holds regulated tables,
dropping any statistics object needs attribution.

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
  registered, with no inheritance, partitioning, extension membership, row level security or
  policies.
- Required columns: `id` (uuid, smallint, integer, bigint, text or varchar with a deterministic
  collation) as the single-column primary key, `version integer NOT NULL` and
  `is_deleted boolean NOT NULL`. Record IDs are 1 to 256 characters with no unsafe characters.
- Column types only from this list: boolean, smallint, integer, bigint, numeric, text,
  varchar, date, timestamp, timestamptz, uuid and jsonb. Arrays, json, floating point, money,
  domains, enums and other user-defined types are refused, because they are recorded lossily
  or can change outside change control. Use numeric for measured values.
- Constraints, defaults, generated columns, index expressions and index predicates may use
  only functions on an allowlist of immutable built-ins (type conversions, and string,
  numeric, date and time, array-length and jsonb functions such as `lower`, `btrim`, `round`,
  `date_trunc`, `timezone` and `jsonb_typeof`), immutable built-in operators and built-in
  collations. Types in expressions: `bool`, `int2`, `int4`, `int8`, `numeric`, `float4`,
  `float8`, `text`, `varchar`, `bpchar`, `"char"`, `name`, `date`, `timestamp`, `timestamptz`,
  `interval`, `uuid`, `jsonb` and `jsonpath`. Arrays of these are allowed too. The types that
  are not column types carry intermediate values only (for example `random()` or
  `taken_at + interval '7 days'` on a `timestamp` column). `position` and `SIMILAR TO` are
  allowed like their equivalents.
- Column defaults (not generated columns) may also use allowlisted built-ins whatever their
  volatility, and SQL value functions such as `CURRENT_DATE` and `CURRENT_USER`, because the
  value written is audited. Everywhere else (constraints, generated columns, index
  expressions and predicates, policies, trigger conditions), these are refused, `age` on
  `timestamptz` is refused, and `AT TIME ZONE` (timezone) and three-argument `date_trunc` are
  allowed only with a constant full zone name such as `'America/New_York'`, or `'UTC'`: a zone
  abbreviation such as `'EST'` depends on the session. The only other functions allowed are the
  value generators `now`, `statement_timestamp`, `transaction_timestamp`, `clock_timestamp`,
  `nextval`, `gen_random_uuid`, `random` and `timeofday`, normally in defaults. Subqueries, row
  comparisons, XML, domain coercions and text conversions whose result depends on session
  settings (date and time, interval or floating-point text) are refused. The refusal message
  names anything not on the list; the allowlist is in migration 009.
- Statistics objects may cover plain columns only, every index must be valid, and a unique
  index must enforce uniqueness immediately unless its constraint is deferrable.
- No triggers other than the core's own and PostgreSQL's enabled foreign key triggers, and no
  rewrite rules. `id` cannot be a generated column.
- No default operator class for a built-in type that is not built in, anywhere in the
  database (comparisons such as `GREATEST` use it without naming it).

Each refusal names the constraint, default, index, policy or trigger it is in.
- A jsonb value may not be the JSON literal `null` (P1111), because the audit trail could not
  tell it from SQL NULL. Store SQL NULL instead.

Registration runs only in READ COMMITTED (P1306). It resets the table's privileges to what
`part11_app` needs; grant read access to any other role again afterwards. Grants are not
audited (record them under your change control); `verify_controls` checks them against the
privilege allowlist, which accepts SELECT for other roles.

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

## Demonstration app

`apps/em_trending` is a small environmental monitoring trending app built on this core: result
entry and correction with reasons, trend rules and charts, a monthly review signed twice with
re-authentication, and a verification page that catches a change made behind the application.
It is a demonstration, not a validated system. See its README to run it.

## Usage

```python
import psycopg
from part11core import apply_migrations, audited_transaction, verify_audit_chain

# Once, as the schema owner. The owner role cannot log in (Deployment requirements): an
# administrator connects and assumes it, and the session is captured by database audit
# logging. Registration is an attributed change, made before any data is written:
with psycopg.connect(ADMIN_DSN, autocommit=True) as owner:
    owner.execute(f'SET ROLE "{OWNER_ROLE}"')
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
client validation. `verify_deployment` reports three of them from inside the database (a
superuser schema owner, a schema owner that can log in, and a missing `part11_verify` role);
`verify_controls` reports the privilege items; the migration runner refuses an unsupported
PostgreSQL version or database encoding; the rest can be checked only outside the database.

- **Supported versions:** PostgreSQL 16 only (the shipped function manifest is tied to its
  catalog output) and Python 3.11 or later. Upgrades are supported from 0.7.0 onward; an
  earlier installation is reinstalled, not upgraded.
- **Prepared transactions:** `max_prepared_transactions = 0`. A transaction prepared inside an
  audited block would hold the audit-trail lock after its session ends. `verify_deployment`
  warns if prepared transactions are enabled or open.
- **Database encoding:** UTF8. The migration runner refuses any other encoding, because the
  database and the library must apply the same character rules.
- **Clock:** the database server's clock synchronized to a trusted time source (NTP or the
  cloud provider's time service). Audit and signature timestamps come from it.
- **Roles:** a dedicated NOLOGIN schema-owner role, assumed only through audited break-glass
  `SET ROLE`; a separate application login role in `part11_app` that is not a superuser, cannot
  create roles and does not bypass row security; a separate login role in `part11_verify` for
  scheduled verification. Migration 009 creates `part11_verify` when the migration role can
  create roles; otherwise a role administrator creates it (`CREATE ROLE part11_verify
  NOLOGIN`) and the schema owner then runs `SELECT part11.grant_verification_role()`.
  `verify_deployment` warns if it is missing. Set `idle_in_transaction_session_timeout` on
  every login role that can read regulated tables (reporting roles included): a schema change
  waits for their open transactions while holding the audit-trail lock. Grant `part11_app`
  USAGE on every schema that holds regulated tables (the `public` schema already has it), and
  set `ALTER ROLE <application login> SET idle_in_transaction_session_timeout = '30s'` so a
  transaction opened outside the audited path cannot hold locks indefinitely.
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
- **Sessions:** audited transactions are abandoned after 30 idle seconds and wait at most 30
  seconds for any lock unless the caller sets `lock_timeout`; callers should retry
  serialization failures, deadlocks and lock timeouts (the API answers 503 with
  Retry-After, both for signing and for audited writes). Every audited transaction takes one
  global lock, the audit-trail lock, when it begins and holds it until it ends, so keep
  transactions short: in development measurements, 16,000 rows in one transaction took 4.2 to
  4.9 s (about 0.26 to 0.31 ms per audited row; these figures are not part of the test
  evidence, so measure throughput in the client environment), and a rebaseline holds the lock
  for its whole run.
  Because audited transactions and signatures take this lock before any other, they queue
  instead of deadlocking. Code that writes outside `audited_transaction` can still deadlock
  with them; PostgreSQL detects that within a second and the retried write succeeds.

## Error codes

Every refusal raised by a core function or trigger uses a SQLSTATE in the P1xxx range (see
`part11core/errors.py`). Constraints on the audit trail, signatures and regulated records back
these checks up and are not expected to fire. Invalid signature meanings and
separation-of-duties rules are refused by ordinary check and foreign key constraints (23514
and 23503); an invalid setting is accepted but disables signing (P1211) and is reported by
`verify_controls`.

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
| P1111 | A jsonb column cannot hold the JSON literal null (use SQL NULL) |
| P1112 | The chain state can be changed only by the audit trail |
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
| P1303 | Schema change would break the regulated-table rules, rename a regulated table or its schema, or drop a regulated table or its core triggers |
| P1304 | Configuration keys cannot be renamed in place |
| P1305 | CREATE or DROP INDEX CONCURRENTLY refused |
| P1306 | Registration must run in READ COMMITTED |
| P1307 | Schema change would alter recorded values (a type change or USING rewrite) |
| P1308 | The verification role part11_verify does not exist |
| P1309 | Built-ins differ from their audited baseline (upgrade or schema change stopped) |
| P1310 | The database must use UTF8 encoding |
| P1401 | Verification must run in READ COMMITTED |

"Unsafe characters" are control characters (a line feed is allowed in signature comments) and
invisible, bidirectional or otherwise default-ignorable formatting characters that could make
recorded text display as something else: U+00AD, U+034F, U+061C, U+115F, U+1160, U+17B4,
U+17B5, U+180E, U+200B, U+200E, U+200F, U+2028 to U+202E, U+2060 to U+206F, U+3164, U+FEFF,
U+FFA0, U+FFF9 to U+FFFB, U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A, U+E0000 to U+E00FF and
U+E01F0 to U+E0FFF. The zero-width joiner and non-joiner and the variation selectors are
allowed, because writing systems and emoji need them.

## Upgrading

Migrate the database before starting application servers on the new version: the library
refuses a database that has not been migrated, and the API answers 503 until it is. Run
`apply_migrations` as the schema owner with the new version installed. Upgrades are
supported from 0.7.0 onward; the runner refuses older installations and any database whose
applied migrations differ from the shipped files. After upgrading:

1. If the migration role is not a superuser, a superuser installs any DDL event trigger the
   upgrade added (`verify` reports it missing; the commands are under "DDL change control").
2. Run `python -m part11core verify`. A table registered under an earlier version with a
   column type or expression that this version refuses (for example `double precision` or
   `char`) is reported. Attributed changes that add no new problem remain allowed on it.
3. Remediate each reported column with attributed changes. Where every recorded value
   converts exactly through text, change the type in place, for example
   `ALTER TABLE temps ALTER COLUMN temp_c TYPE numeric USING temp_c::text::numeric`; change
   control refuses the change (P1307) if any value would read differently. Otherwise add a
   column of an allowed type, copy each value into it with audited updates (the copy is in the
   audit trail), drop the old column, and rebaseline the table. The old values remain in the
   audit trail. A soft-deleted record cannot be changed, so it keeps no value in the new
   column; its value remains in the audit trail. Rebaseline after removing columns and again
   after adding them: a rebaseline refuses a record that both lost and gained columns.
4. If PostgreSQL itself was updated and `verify_controls` reports that built-ins differ from
   their baseline, confirm the update was approved, then record the new baseline with
   `SELECT part11.rebaseline_builtins()` in an audited transaction.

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
