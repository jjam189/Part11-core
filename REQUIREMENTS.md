# Part 11 Core Requirements (v0.2, draft)

Status: draft covering increments 1 and 2 (audit trail, versioned records, identity). Electronic
signatures, exports and workflow are later increments.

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
| CORE-AUD-006 | Each audit entry is cryptographically chained to the preceding entry, and verification detects any altered, removed or reordered entry. Concurrent writers and rolled-back transactions do not break the chain. | High |
| CORE-AUD-007 | Audit timestamps are taken from the database server clock and cannot be supplied by the client. | High |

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
| CORE-IAM-004 | App roles come only from an explicit mapping of identity provider roles. Unmapped roles grant nothing, and actions are refused when the user lacks the required role. | High |
| CORE-IAM-005 | The time of the user's last interactive authentication is available to later controls, so that electronic signatures can require recent re-authentication. | High |

## Known limits

- A database superuser can bypass triggers. The hash chain makes that tampering detectable,
  but deletion of the newest entries is only detectable once the chain head is anchored to
  write-once storage outside the database (planned increment).
- The core trusts that a client module opens audited transactions only through `Part11.audited`,
  which takes the actor from the validated token. Code review and the module's own validation
  must confirm this.
- Session inactivity locking is a front-end control and is not yet implemented.
