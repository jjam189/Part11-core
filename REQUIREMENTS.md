# Part 11 Core Requirements (v0.5.0, draft)

Status: draft covering increments 1 to 3 (audit trail, versioned records, identity, electronic
signatures), the 0.4.0 audit hardening and the 0.5.0 change control. Workflow, exports and deployment are later
increments. Not validated. See docs/PART11_MATRIX.md for the clause-by-clause status.

Every requirement is tested by at least one automated test tagged with its ID. Run
`pytest --trace-out traceability.csv` to produce the requirement-to-test trace.

## Audit trail

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-AUD-001 | Every creation, change and deletion of a regulated record produces an audit entry recording the user, timestamp, table, record ID, action, record version, previous values and new values. | High |
| CORE-AUD-002 | A write to a regulated record is rejected unless an authenticated user is attributed to the current transaction. The database refuses attribution set for a whole session, through connection options, or in an earlier transaction. | High |
| CORE-AUD-003 | A change or deletion of a regulated record, a configuration change or a schema rebaseline is rejected unless a reason for change of 5 to 2000 characters is supplied. Attributed user IDs are limited to 256 characters. Neither may contain control characters. | High |
| CORE-AUD-004 | Audit entries cannot be modified, deleted or truncated by the application role, or by any user while database controls are active. | High |
| CORE-AUD-005 | The application role cannot write audit entries directly; entries are created only by the database controls. | High |
| CORE-AUD-006 | Each audit entry is cryptographically chained to the preceding entry, and verification detects any altered, removed, reordered or skipped entry, including removal of the newest entries unless the chain state is also altered. Entry IDs are gapless from 1. Concurrent writers, rolled-back transactions and any transaction isolation level cannot fork or break the chain; under SERIALIZABLE a conflicting writer fails with a serialization error and must retry. | High |
| CORE-AUD-007 | Audit timestamps are taken from the database server clock, cannot be supplied by the client, and are unaffected by the session's time zone. | High |
| CORE-AUD-008 | Changes to core configuration (settings, signature meanings, separation-of-duties rules) require an attributed user and a reason, are written to the audit trail, and cannot be made by the application role. | High |
| CORE-AUD-009 | The newest audit entry's ID and hash can be anchored to storage outside the database, and verification against the anchors detects any rewrite or removal of anchored history, including an internally consistent recomputation of the chain. | High |
| CORE-AUD-010 | A record's complete audit history, including signatures, can be retrieved for review in readable form showing who, what (each changed field's previous and new value), when and why. | High |
| CORE-AUD-011 | Live regulated data reconciles with the audit trail: verification reports any row that differs from its newest audited state, any row without an audit entry, any audited record missing from its table, and any signature that does not match its audit entry in either direction. An approved schema change is recorded as attributed, reasoned SCHEMA entries by rebaselining. | High |
| CORE-AUD-012 | The audit chain can be verified independently of the database's own code, by recomputing every hash in the application process. | High |

## Versioned records

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-REC-001 | Regulated records cannot be hard-deleted. Deletion is a recorded soft delete. | High |
| CORE-REC-002 | Record versions start at 1 and increment on every change. Client-supplied version values are ignored. | High |
| CORE-REC-003 | A deleted record cannot be changed or restored, and a record cannot be created in a deleted state. | High |
| CORE-REC-004 | Regulated tables cannot be truncated. | High |
| CORE-REC-005 | A table can only be registered as regulated if it is an ordinary, non-temporary table outside the core schema, takes no part in inheritance or partitioning, has id as its single-column primary key of type uuid, smallint, integer, bigint, text or varchar with a deterministic collation, and has NOT NULL integer version and boolean is_deleted columns. | High |
| CORE-REC-006 | Audit entries and signatures identify a regulated table by its registered name, so renaming the table cannot split its history or detach its signatures. A rename is reported by the control check. | Not high |

## Identity and access

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-IAM-001 | Every API request must carry a valid access token from the deployment's identity provider; requests without one are rejected. | High |
| CORE-IAM-002 | Tokens are accepted only if signed with the identity provider's published asymmetric key (RS256), unexpired, issued by the configured issuer, for the configured audience and, for Entra ID, the configured tenant, with a lifetime of at most 24 hours and no authentication time later than issue. Unsigned, symmetric, tampered and malformed tokens are rejected. | High |
| CORE-IAM-003 | The user recorded in the audit trail is the stable directory identifier from the validated token, never a username, display name or any value supplied in the request. | High |
| CORE-IAM-004 | App roles come only from an explicit mapping of identity provider roles. Unmapped roles grant nothing, an empty mapping grants no roles, and actions are refused when the user lacks the required role. | High |
| CORE-IAM-005 | The time of the user's last interactive authentication is available to later controls, so that electronic signatures can require recent re-authentication. | High |
| CORE-IAM-006 | Only delegated user access tokens are accepted: tokens without delegated scopes (ID tokens, application-only tokens), tokens marked as application tokens, and tokens lacking the configured required scope are rejected. | High |

## Electronic signatures

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-SIG-001 | Each signature records the signer's stable ID, printed name, username (when the identity provider supplies one), the server date and time, and the meaning of the signature. The human-readable form shows the printed name, username, date and time in UTC, and meaning (21 CFR 11.50). Signing is refused if the identity provider supplies no printed name. | High |
| CORE-SIG-002 | A signature applies to the exact record version the signer was shown; signing is refused if the record has changed since. | High |
| CORE-SIG-003 | Signing requires interactive authentication at the identity provider within the preceding 5 minutes (configurable, at most 60), with a clock-skew allowance of 60 seconds (configurable, at most 300) in each direction, enforced by the database against its own clock. Missing or invalid settings disable signing entirely (fail closed). A stale login receives a step-up challenge (RFC 9470). | High |
| CORE-SIG-004 | A signature is shown as applying to the current record only while the record's content hash matches the signed content. Any later change, including one made behind the controls, ends that. | High |
| CORE-SIG-005 | Signatures are bound to record content by SHA-256 hash and cannot be transferred to another record or version, or have their details altered, without detection (21 CFR 11.70). | High |
| CORE-SIG-006 | A person may not sign the same record version with mutually exclusive meanings (by default Reviewed and Approved), or sign the same version twice with the same meaning, including through simultaneous signings. | High |
| CORE-SIG-007 | Each signature meaning requires a configured app role (by default Reviewer for Reviewed and Approver for Approved). | High |
| CORE-SIG-008 | Every signing event is written to the audit trail. Signatures can be created only through the signing function, including by the schema owner while the controls are active, and cannot be altered or deleted. | High |
| CORE-SIG-009 | Deleted records cannot be signed, and only configured signature meanings are accepted. | Not high |
| CORE-SIG-010 | Each signature requires its own interactive authentication: an authentication event (signer and authentication time, in whole seconds) used for one signature cannot be used for another (21 CFR 11.200(a)(1), applied strictly). | High |
| CORE-SIG-011 | Signature verification and record reconciliation give the same result in every session, whatever its time zone, date style or floating-point display settings. | High |

## System controls

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-SYS-001 | Each applied database migration is recorded with its SHA-256 hash, and the migration runner refuses to proceed if an applied migration differs from the shipped version. | High |
| CORE-SYS-002 | Every privileged (SECURITY DEFINER) database function pins its search path with pg_temp last and is not executable by PUBLIC, and the application role cannot create objects in the core schema. | High |
| CORE-SYS-003 | Control triggers fire in every session mode, including replication mode, and a control check reports any missing or weakened trigger, rewrite rule, excess privilege, unpinned privileged function, missing chain state or invalid signature setting. | High |
| CORE-SYS-004 | Failed authentication, refused authorization and refused signatures are logged as security events with the stable actor ID where known, with attacker-supplied text escaped so it cannot forge log lines. Authentication failures return no detail about which check failed, and authorization failures do not name the required role. | Not high |
| CORE-SYS-005 | Privileged database functions run dynamic SQL only against relations resolved through the regulated-table registry, never against a relation named by the caller, and the application role cannot create temporary objects. | High |
| CORE-SYS-006 | Every core database function is compared with a fingerprint manifest shipped in the package, so a replaced, altered, missing or added function is reported, independently of the database's own code. | High |
| CORE-SYS-007 | The API refuses to connect to a database over a network unless TLS is required (sslmode require, verify-ca or verify-full). | High |
| CORE-SYS-008 | Every schema change to a regulated table or the core schema (including disabling a trigger, renaming, adding, dropping or altering columns, creating or dropping triggers, rules or indexes, dropping the table, and creating or altering core functions) must run in a transaction attributed to a user with a reason, and is written to the audit trail as a DDL entry; otherwise it is rolled back. Migrations are attributed to the migration runner. The change control fires in every session mode, and the control check reports it if missing or disabled. Privilege grants are not covered by change control; excess privileges are reported by the control check (CORE-SYS-003). | High |
| CORE-SYS-009 | A single command runs every integrity check and returns a machine-readable report with a non-zero exit status when any check finds a problem or cannot run, and a second command appends the chain head to the anchor store, so both can be scheduled and alerted on. | High |

## Known limits

- A database superuser can disable triggers. Tampering is then detectable through the hash
  chain, the chain state, signature verification and external anchors, but changes made after
  the most recent anchor can be hidden by a superuser who rewrites the chain and the chain
  state together, and a later anchor would then record the altered state. Anchor frequency
  bounds that window. The production anchor store
  (write-once storage under a separate identity) and its schedule belong to the deployment
  increment.
- The schema owner (migration role) is a privileged administrator for the core schema, like a
  superuser. Controls make its misuse deliberate and detectable rather than impossible: it
  could, for example, set the signing marker and forge a signature with a matching audit
  entry. Its credentials must be held under break-glass control, never used by the
  application, and its sessions logged by database-level audit logging in the deployment.
- Schema changes to regulated tables are change-controlled. They are detected by
  `verify_records` until rebaselined, and they end `applies_to_current` for existing
  signatures (the safe direction).
- The audit trail stores the identity provider's stable user ID. Resolving it to a person
  over the retention period depends on the client keeping directory records; a captured
  user directory snapshot is planned with exports.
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
