# Part 11 Core Requirements (v0.8.0, draft)

Status: draft covering increments 1 to 3 (audit trail, versioned records, identity, electronic
signatures), the 0.4.0 to 0.8.0 audit and red-team hardening. Workflow, exports and deployment are later
increments. Not validated. See docs/PART11_MATRIX.md for the clause-by-clause status.

Every requirement is tested by at least one automated test tagged with its ID. Run
`pytest --trace-out <path>` to produce the requirement-to-test trace.

"Unsafe characters", wherever used below, means control characters (U+0000 to U+001F and
U+007F to U+009F; a line feed is allowed only in signature comments) and the invisible or
bidirectional formatting characters U+061C, U+180E, U+200B, U+200E, U+200F, U+2028 to U+202E,
U+2060 to U+2064, U+2066 to U+206F, U+FEFF and U+FFF9 to U+FFFB. The database and the Python
library refuse the same set (U+0000 cannot occur in database text at all); Python also refuses
unpaired surrogates, which cannot be encoded. Every refusal raised by a core function or trigger uses a P1xxx SQLSTATE.

## Audit trail

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-AUD-001 | Every creation, change and deletion of a regulated record produces an audit entry recording the user, timestamp, table, record ID, action, record version, previous values and new values. | High |
| CORE-AUD-002 | A write to a regulated record is rejected unless an authenticated user is attributed to the current transaction. The database refuses attribution left from an earlier transaction, and the library refuses to report success for a transaction that failed and was rolled back, or that was ended by COMMIT or ROLLBACK sent as SQL inside the audited block. The application is the trust boundary for attribution (see Known limits). | High |
| CORE-AUD-003 | A change or deletion of a regulated record, a configuration change, a schema change or a rebaseline is rejected unless a reason for change of 5 to 2000 characters is supplied. Attributed user IDs are limited to 256 characters. Neither may contain unsafe characters. The database refuses these with P1101 (user ID) and P1102 or P1110 (reason). | High |
| CORE-AUD-004 | Audit entries cannot be modified, deleted or truncated by the application role, or by any user while database controls are active. | High |
| CORE-AUD-005 | The application role cannot write audit entries directly; entries are created only by the database controls. (The schema owner is a privileged administrator; see Known limits.) | High |
| CORE-AUD-006 | Each audit entry is cryptographically chained to the preceding entry, and verification detects any altered, removed, reordered or skipped entry, including removal of the newest entries unless the chain state is also altered. Entry IDs are gapless from 1. Concurrent writers, rolled-back transactions, savepoints and any transaction isolation level cannot fork or break the chain; under REPEATABLE READ or SERIALIZABLE, a writer whose snapshot predates another writer's commit fails with a serialization error and must retry. The cost of each audit entry does not grow with the number of entries already written in the same transaction. | High |
| CORE-AUD-007 | Audit timestamps are taken from the database server clock, cannot be supplied by the client, and are unaffected by the session's time zone. | High |
| CORE-AUD-008 | Changes to core configuration (settings, signature meanings, separation-of-duties rules) and the registration of regulated tables require an attributed user and a reason, are written to the audit trail, and cannot be made by the application role. The shipped configuration is baselined in the audit trail at installation, and the control check reports any configuration that differs, compared as exact text, from its newest audited state. A configuration key cannot be renamed in place (P1304); it is deleted and added again. | High |
| CORE-AUD-009 | The newest audit entry's ID and hash can be anchored to storage outside the database, and verification against the anchors detects any rewrite or removal of anchored history, including an internally consistent recomputation of the chain. | High |
| CORE-AUD-010 | A record's complete audit history, including signatures, can be retrieved for review in readable form showing who, what (each changed field's previous and new value, exactly as recorded, so a change of decimal precision or from true to 1 is shown), when and why. | High |
| CORE-AUD-011 | Live regulated data reconciles with the audit trail: verification reports any row that differs from its newest audited state, any row without an audit entry, any audited record missing from its table, and any signature that does not match its audit entry in either direction, comparing recorded values as exact text (so 0.10 changed to 0.100 is reported). Reconciliation runs only in READ COMMITTED (P1401 otherwise) and locks each table before reading it with a fresh snapshot, so an approved change that commits while it waits is not reported as tampering. An approved schema change is recorded as attributed, reasoned SCHEMA entries by rebaselining, which blocks writes to the table while it runs. | High |
| CORE-AUD-012 | The audit chain can be verified independently of the database's own code, by recomputing every hash in the application process, streaming entries so memory does not grow with the trail, and without false alarms while writes are in progress. | High |

## Versioned records

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-REC-001 | Regulated records cannot be hard-deleted. Deletion is a recorded soft delete. | High |
| CORE-REC-002 | Record versions start at 1 and increment on every change. Client-supplied version values are ignored. | High |
| CORE-REC-003 | A deleted record cannot be changed or restored, a record cannot be created in a deleted state, and a record's ID cannot be changed, including by reformatting it. | High |
| CORE-REC-004 | Regulated tables cannot be truncated. | High |
| CORE-REC-005 | A table can be registered as regulated, and a schema change to a registered table is accepted, only if the table meets every regulated-table rule: an ordinary, logged, non-temporary heap table outside the core schema; no inheritance, partitioning, row level security or policies; id as the single-column primary key of type uuid, smallint, integer, bigint, text or varchar with a deterministic collation; NOT NULL integer version and boolean is_deleted columns; column types only from boolean, smallint, integer, bigint, numeric, text, varchar, date, timestamp, timestamptz, uuid and jsonb; only built-in collations; constraints, defaults, generated columns and index expressions that use only built-in functions, operators, types and collations, no volatile function other than nextval, gen_random_uuid, random, clock_timestamp and timeofday, and no function that can run arbitrary SQL; indexes with built-in access methods and operator classes; and no triggers other than the core's own and no rewrite rules. Registration locks the table before checking it and refuses a table that already holds rows. Every record ID written is 1 to 256 characters with no unsafe characters (P1109), so every record can be signed. | High |
| CORE-REC-006 | Audit entries and signatures identify a regulated table by its registered name, which is its quoted, schema-qualified identifier, unique among registered tables, and never reused once it has audit history. A regulated table cannot be renamed or moved to another schema, and a schema holding one cannot be renamed, even under attribution, so its history and signatures always resolve under one name, and no two tables can share history. A rename made outside change control is reported by the control check. | High |

## Identity and access

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-IAM-001 | Every API request must carry a valid access token from the deployment's identity provider; requests without one are rejected. | High |
| CORE-IAM-002 | Tokens are accepted only if signed with a key from the identity provider's published key set (JWKS) using RS256, unexpired, issued by the configured issuer, for the configured audience and, for Entra ID, the configured tenant, with a lifetime of at most 24 hours and an authentication time no later than the issue time plus the 60-second clock allowance. Unsigned, symmetric, tampered and malformed tokens are rejected. The key set is cached; a token naming an unknown key triggers at most one refetch per 60 seconds. | High |
| CORE-IAM-003 | The user recorded in the audit trail is the stable directory identifier from the validated token, never a username, display name or any value supplied in the request. | High |
| CORE-IAM-004 | App roles come only from an explicit mapping of identity provider roles. Unmapped roles grant nothing, an empty mapping grants no roles, and actions are refused when the user lacks the required role. | High |
| CORE-IAM-005 | The time of the user's last interactive authentication is available to later controls, so that electronic signatures can require recent re-authentication. | High |
| CORE-IAM-006 | Only delegated user access tokens are accepted: tokens without delegated scopes (ID tokens, application-only tokens), tokens marked as application tokens, and tokens lacking the configured required scope are rejected. | High |

## Electronic signatures

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-SIG-001 | Each signature records the signer's stable ID, printed name, username (when the identity provider supplies one), the server date and time, and the meaning of the signature. The human-readable form shows the printed name, username, date and time in UTC, and meaning (21 CFR 11.50). Signing is refused if the identity provider supplies no printed name. | High |
| CORE-SIG-002 | A signature applies to the exact record version the signer was shown; signing is refused if the record has changed since. | High |
| CORE-SIG-003 | Signing requires interactive authentication at the identity provider within the preceding 300 seconds (configurable, at most 3,600), with a clock allowance of 60 seconds (configurable, at most 300) in each direction, so a login up to 360 seconds old is accepted by default and an older one is refused. The database reads the window, the clock allowance, the signature meanings and the separation-of-duties rules only after taking its locks, and enforces the window against its own clock at that moment, so a configuration change committed while the signing waited applies to it. Missing or invalid settings disable signing entirely (fail closed). A stale login receives a step-up challenge (RFC 9470). | High |
| CORE-SIG-004 | A signature is shown as applying to the current record only while the record's content hash matches the signed content. Any later change, including one made behind the controls, ends that. | High |
| CORE-SIG-005 | Signatures are bound to record content by SHA-256 hash and cannot be transferred to another record or version, or have their details altered, without detection (21 CFR 11.70). | High |
| CORE-SIG-006 | A person may not sign the same record version with mutually exclusive meanings (by default Reviewed and Approved), or sign the same version twice with the same meaning, including through simultaneous signings. | High |
| CORE-SIG-007 | Each signature meaning requires a configured app role (by default Reviewer for Reviewed and Approver for Approved). | High |
| CORE-SIG-008 | Every signing event is written to the audit trail. Signatures can be created only through the signing function and cannot be altered or deleted while the controls are active. The schema owner can deliberately bypass this (see Known limits). | High |
| CORE-SIG-009 | Deleted records cannot be signed, and only configured signature meanings are accepted. | Not high |
| CORE-SIG-010 | Each signature requires its own interactive authentication: an authentication event (signer and authentication time, in whole seconds) used for one signature cannot be used for another (21 CFR 11.200(a)(1), applied strictly). | High |
| CORE-SIG-011 | Signature verification and record reconciliation give the same result in every session, whatever its time zone, date style or floating-point display settings. | High |
| CORE-SIG-012 | Invalid signing inputs (an overlong printed name, username, record ID or comment, unsafe characters in any of them, versions outside the positive integer range, unknown tables or malformed record IDs) are refused as signature rejections (P1201 or P1213 in the database), never as server errors, and transient conflicts (deadlocks, serialization failures) are reported as retryable. A missing database privilege is a deployment fault and is raised as one, not as a refused signature. | Not high |

## System controls

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-SYS-001 | Each applied database migration is recorded with its SHA-256 hash in an append-only ledger, and the migration runner refuses to proceed if an applied migration differs from the shipped version or if the database records a migration this version does not ship. | High |
| CORE-SYS-002 | Every privileged (SECURITY DEFINER) database function pins its search path with pg_temp last and is not executable by PUBLIC, and the application role cannot create objects in the core schema. | High |
| CORE-SYS-003 | Control triggers fire in every session mode, including replication mode, and a control check reports any missing or weakened trigger, rewrite rule, unpinned privileged function, missing chain state, invalid signature setting, or privilege outside the allowlist: on core tables, anything but SELECT for roles other than the owner; on regulated tables, anything but SELECT, INSERT and UPDATE for the application role and SELECT for other roles; anything for PUBLIC; at table or column level; EXECUTE on core functions for anyone but the owner, except the application role on its listed functions; CREATE on the core schema; default privileges for the core owner; and a role holding the application role that is a superuser, can create roles, bypasses row security or holds the core owner role. It also reports any registry entry without a matching registration in the audit trail. | High |
| CORE-SYS-004 | Failed authentication, refused authorization and refused signatures are logged as security events with the stable actor ID where known, with attacker-supplied text escaped so it cannot forge log lines. Authentication failures return no detail about which check failed, and authorization failures do not name the required role. Audited writes and signings that conflict with a concurrent change are answered with 503 and Retry-After. | Not high |
| CORE-SYS-005 | Privileged database functions run dynamic SQL only against relations resolved through the regulated-table registry, never against a relation named by the caller, and the application role cannot create temporary objects. | High |
| CORE-SYS-006 | Every core database function (full definition, including STRICT, security mode and settings), every core table trigger and all three DDL event triggers are compared with a fingerprint manifest shipped in the package, so a replaced, altered, missing or added object is reported, independently of the database's own code. | High |
| CORE-SYS-007 | The API and command-line tool refuse a database connection over a network unless TLS is required, whether the host comes from host, hostaddr or environment variables, refuse service-file connections they cannot check (service= or PGSERVICE) and malformed connection strings before connecting, and confirm after connecting that a network connection is actually encrypted. | High |
| CORE-SYS-008 | Every schema change to a regulated table or the core schema (including disabling a trigger, renaming, adding, dropping or altering columns, creating or dropping triggers, rules or indexes, dropping the table, and creating or altering core functions) must run in a transaction attributed to a user with a reason, and is written to the audit trail as a DDL entry; otherwise it is rolled back. Migrations are attributed to the migration runner. The change control fires in every session mode, and the control check reports it if missing or disabled. Dropping an index on a regulated table is controlled like any other drop, whatever the index is named. Even when attributed, a schema change is refused (P1303) if it would break the regulated-table rules (CORE-REC-005) or rename a regulated table, move it to another schema or rename its schema, and CREATE INDEX CONCURRENTLY and DROP INDEX CONCURRENTLY are refused anywhere in the database before they start (P1305), because they cannot run in an attributed transaction. Privilege grants are not covered by change control; excess privileges (including insert or update rights for any role other than the application role) are reported by the control check (CORE-SYS-003). | High |
| CORE-SYS-009 | A single command runs every integrity check and returns a machine-readable report: exit status 1 when a check finds a problem, 2 when a check cannot run, the database cannot be reached or the connection is refused as insecure, or a configured anchor store is missing or empty, and a warning when no anchor store is configured. A second command appends the chain head to the anchor store, so both can be scheduled and alerted on. | High |
| CORE-SYS-010 | Each regulated table's structure (owner, access method, columns with types, defaults, identity and generated flags and collations, constraints, indexes, triggers, rules, row level security, policies, and any non-built-in functions they depend on, which must be none) is recorded in the hash-chained audit trail at registration and in every audited DDL entry, and nowhere else is used as its baseline. The control check reports any table whose structure differs from its newest chained structure, and any regulated table that breaks the regulated-table rules however that came about. Core relations must be plain tables without row level security, no core function may be STRICT, and every core object must belong to the core schema owner. | High |
| CORE-SYS-011 | The command-line verification reports, as advisory warnings that do not change its exit status, a core schema owned by a superuser or by a role that can log in directly. | Not high |

## Known limits

- A database superuser can disable triggers. Tampering is then detectable through the hash
  chain, the chain state, signature verification and external anchors, but changes made after
  the most recent anchor can be hidden by a superuser who rewrites the chain and the chain
  state together, and a later anchor would then record the altered state. Anchor frequency
  bounds that window. The production anchor store
  (write-once storage under a separate identity) and its schedule belong to the deployment
  increment.
- Attribution: the database refuses attribution left from an earlier transaction, but an
  application that sets it for a whole session and predicts the next transaction ID would
  be accepted. The application, which validates the user's token, is the trust boundary for
  who is acting; the signing role is likewise checked in the application.
- One audited transaction holds the chain lock until it ends, so it blocks every other
  writer. Audited transactions are abandoned after 30 idle seconds, and under REPEATABLE
  READ or SERIALIZABLE concurrent writers fail with retryable serialization errors.
  Throughput is bounded by one writer at a time (on the test server, about 0.26 ms per
  audited row, or 16,000 rows in 4.2 seconds in one transaction). A rebaseline holds the lock
  for its whole run. A schema change touching two regulated tables can deadlock with a writer
  or signer; PostgreSQL detects it within about a second, and the retried operation succeeds.
- The schema owner (migration role) is a privileged administrator for the core schema, like a
  superuser. Without attribution it can change neither data, controls nor structure
  (tests/test_nonsuperuser_owner.py). With ordinary data writes, however, it can append an audit
  entry or a signature attributed to any user, consistent with the chain, and **none of the
  in-database checks can detect such a forgery**. Only controls outside the database detect
  it: the owner role must be NOLOGIN, assumed only through audited break-glass SET ROLE,
  with every session captured by database audit logging (for example pgaudit) shipped to
  storage the database administrators cannot change. `verify_deployment` reports owners that
  can log in or are superusers. A characterization test
  (`test_known_limit_owner_can_write_a_consistent_signature_with_ordinary_writes`) shows the
  limit exactly, so this statement stays true.
- Upgrades are supported from 0.7.0 onward. Earlier versions were development releases that
  were never deployed and are reinstalled rather than upgraded. A table whose structure
  already differed from its audited state when 0.8.0 was installed keeps being reported until
  an attributed change records its structure.
- The registry identifies tables by internal object ID, so a logical dump and restore into a
  new database breaks the link between registry and tables. Use physical backups and
  point-in-time recovery; a logical restore procedure is planned with the deployment
  increment.
- Schema changes to regulated tables are change-controlled. They are detected by
  `verify_records` until rebaselined, and they end `applies_to_current` for existing
  signatures (the safe direction).
- The audit trail stores the identity provider's stable user ID. Resolving it to a person
  over the retention period depends on the client keeping directory records; a captured
  user directory snapshot is planned with exports.
- Verification (`verify_records`, `verify_controls`) runs only in READ COMMITTED. Changes
  committed after one table has been checked are seen at the next run.
- DDL change control needs a superuser to install. Where the migration role is not one, the
  control check reports it missing until a superuser installs it. A superuser can still
  switch it off, make a change and switch it back on; the change is then detectable only
  through the other checks (records, chain, anchors, controls, function manifest).
- `verify_controls` reports the current state of the controls. A superuser who weakens a
  control and restores it between checks leaves no trace in the control state; any data
  changed in that window is detectable as above.
- The core trusts that a client module opens audited transactions only through `Part11.audited`,
  which takes the actor from the validated token. Code review and the module's own validation
  must confirm this.
- Session inactivity locking is a front-end control and is not yet implemented.
- The database trusts the signer's name and authentication time passed by the application from
  the validated token. It enforces the freshness window against its own clock.
- Each client must certify to FDA that its electronic signatures are legally binding
  (21 CFR 11.100(c)) and maintain procedures holding users accountable for their signatures
  (11.10(j)). These are client obligations, not software controls.
