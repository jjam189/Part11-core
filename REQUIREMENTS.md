# Part 11 Core Requirements (v0.1, draft)

Status: draft for the first build increment (audit trail and versioned records). Electronic
signatures, identity provider integration, exports and workflow are later increments.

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

## Known limits of this increment

- A database superuser can bypass triggers. The hash chain makes that tampering detectable,
  but deletion of the newest entries is only detectable once the chain head is anchored to
  write-once storage outside the database (planned increment).
- The `actor` value is trusted from the application layer. The identity provider increment
  will derive it from a validated token, never from user input.
