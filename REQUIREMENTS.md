# Part 11 Core Requirements (v0.3.1, draft)

Status: draft covering increments 1 to 3 (audit trail, versioned records, identity, electronic
signatures). Workflow, exports and deployment are later increments.

Every requirement is tested by at least one automated test tagged with its ID. Run
`pytest --trace-out traceability.csv` to produce the requirement-to-test trace.

## Audit trail

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-AUD-001 | Every creation, change and deletion of a regulated record produces an audit entry recording the user, timestamp, table, record ID, action, record version, previous values and new values. | High |
| CORE-AUD-002 | A write to a regulated record is rejected unless an authenticated user is attributed to the transaction. Attribution does not carry over to a later transaction. | High |
| CORE-AUD-003 | A change or deletion of a regulated record is rejected unless a reason for change is supplied. | High |
| CORE-AUD-004 | Audit entries cannot be modified, deleted or truncated by the application role, or by any user while database controls are active. | High |
| CORE-AUD-005 | The application role cannot write audit entries directly; entries are created only by the database controls. | High |
| CORE-AUD-006 | Each audit entry is cryptographically chained to the preceding entry, and verification detects any altered, removed or reordered entry, including removal of the newest entries unless the chain state is also altered. Entry IDs are gapless. Concurrent writers, rolled-back transactions and any transaction isolation level cannot fork or break the chain. | High |
| CORE-AUD-007 | Audit timestamps are taken from the database server clock and cannot be supplied by the client. | High |
| CORE-AUD-008 | Changes to core configuration (settings, signature meanings, separation-of-duties rules) require an attributed user and a reason, are written to the audit trail, and cannot be made by the application role. | High |

## Versioned records

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-REC-001 | Regulated records cannot be hard-deleted. Deletion is a recorded soft delete. | High |
| CORE-REC-002 | Record versions start at 1 and increment on every change. Client-supplied version values are ignored. | High |
| CORE-REC-003 | A deleted record cannot be changed or restored, and a record cannot be created in a deleted state. | High |
| CORE-REC-004 | Regulated tables cannot be truncated. | High |
| CORE-REC-005 | A table can only be registered as regulated if it has the required id, version and is_deleted columns. | Not high |

## Identity and access

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-IAM-001 | Every API request must carry a valid access token from the deployment's identity provider; requests without one are rejected. | High |
| CORE-IAM-002 | Tokens are accepted only if signed with the identity provider's published asymmetric key (RS256), unexpired, and issued by the configured issuer, for the configured audience and, for Entra ID, the configured tenant. Unsigned, symmetric, tampered and malformed tokens are rejected. | High |
| CORE-IAM-003 | The user recorded in the audit trail is the stable directory identifier from the validated token, never a username, display name or any value supplied in the request. | High |
| CORE-IAM-004 | App roles come only from an explicit mapping of identity provider roles. Unmapped roles grant nothing, an empty mapping grants no roles, and actions are refused when the user lacks the required role. | High |
| CORE-IAM-005 | The time of the user's last interactive authentication is available to later controls, so that electronic signatures can require recent re-authentication. | High |

## Electronic signatures

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-SIG-001 | Each signature records the signer's stable ID, printed name, username, the server date and time, and the meaning of the signature, and can be displayed in human-readable form with all of these (21 CFR 11.50). Signing is refused if the identity provider supplies no printed name. | High |
| CORE-SIG-002 | A signature applies to the exact record version the signer was shown; signing is refused if the record has changed since. | High |
| CORE-SIG-003 | Signing requires interactive authentication at the identity provider within the preceding 5 minutes (configurable), enforced by both the application and the database. A stale login receives a step-up challenge (RFC 9470). | High |
| CORE-SIG-004 | A signature is shown as applying to the current record only while the record's content hash matches the signed content. Any later change, including one made behind the controls, ends that. | High |
| CORE-SIG-005 | Signatures are bound to record content by SHA-256 hash and cannot be transferred to another record or version, or have their details altered, without detection (21 CFR 11.70). | High |
| CORE-SIG-006 | A person may not sign the same record version with mutually exclusive meanings (by default Reviewed and Approved), or sign the same version twice with the same meaning. | High |
| CORE-SIG-007 | Each signature meaning requires a configured app role (by default Reviewer for Reviewed and Approver for Approved). | High |
| CORE-SIG-008 | Every signing event is written to the audit trail. Signatures can be created only through the signing function and cannot be altered or deleted. | High |
| CORE-SIG-009 | Deleted records cannot be signed, and only configured signature meanings are accepted. | Not high |

## System controls

| ID | Requirement | Risk |
| --- | --- | --- |
| CORE-SYS-001 | Each applied database migration is recorded with its SHA-256 hash, and the migration runner refuses to proceed if an applied migration differs from the shipped version. | High |
| CORE-SYS-002 | Every privileged (SECURITY DEFINER) database function pins its search path with pg_temp last and is not executable by PUBLIC, and the application role cannot create objects in the core schema. | High |

## Known limits

- A database superuser can bypass triggers. The hash chain makes that tampering detectable,
  but deletion of the newest entries is only detectable once the chain head is anchored to
  write-once storage outside the database (planned increment).
- The core trusts that a client module opens audited transactions only through `Part11.audited`,
  which takes the actor from the validated token. Code review and the module's own validation
  must confirm this.
- Session inactivity locking is a front-end control and is not yet implemented.
- The database trusts the signer's name and authentication time passed by the application from
  the validated token. It enforces the freshness window against its own clock.
- Each client must certify to FDA that its electronic signatures are legally binding
  (21 CFR 11.100(c)) and maintain procedures holding users accountable for their signatures
  (11.10(j)). These are client obligations, not software controls.
