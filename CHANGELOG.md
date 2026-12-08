# Changelog

## 0.3.1 (quality review)

A full review of increments 1 to 3, conducted as a QA head would before validation. No version
has been deployed, so migrations 001 and 002 were corrected in place. From the first
deployment on, applied migrations are frozen and every change ships as a new migration
(enforced by the checksum check below).

### Defects fixed

| Severity | Finding | Fix |
| --- | --- | --- |
| Critical | Two writers in REPEATABLE READ or SERIALIZABLE transactions could fork the audit chain, because the newest entry was read from a stale snapshot. Reproduced by a failing test before the fix. | Chain position is claimed by updating a single locked chain-state row. Stale writers now fail with a serialization error instead of forking. |
| High | Privileged database functions listed no `pg_temp` in their search path, so PostgreSQL would search a caller's temporary objects first. | All SECURITY DEFINER functions pin `pg_catalog, part11, pg_temp`; a test checks every such function. |
| High | A signature's details (signer, meaning, time) could be altered behind the controls without `verified` turning false. | Verification also compares each signature with its audited SIGN entry. |
| High | An empty role map granted every identity provider role as an app role. | Role mapping fails closed: no map, no roles. |
| High | Changes to settings, signature meanings and separation-of-duties rules were not audited. | Configuration changes need an attributed user and a reason and are written to the audit trail (CORE-AUD-008). |
| Medium | Signing used the user's username or directory ID as the printed name when the token had no name claim. | Signing requires the name claim. |
| Medium | Deletion of the newest audit entries was undetectable. | Verification compares the chain state row with the newest entry. External anchoring remains planned for full coverage. |
| Medium | Applied migrations were not protected against later edits. | Migration hashes are recorded and checked on every run (CORE-SYS-001). |
| Medium | Signature tests built their users at import time, so a suite running longer than 5 minutes would fail spuriously. | Users are built per test. |
| Low | Audit IDs had gaps after rollbacks, which weakened gap-based review. | IDs are assigned from the chain state row and are gapless. |
| Low | Some trigger functions remained executable by PUBLIC. | Revoked. |

### Redundancy removed

- The re-authentication window and clock skew were defined in both Python and SQL. The database
  is now the single authority, and Python reads the window from it.
- `Principal.authenticated_within` duplicated the database check and was removed.
- SQLSTATE codes and exceptions were scattered across modules; they now live in `errors.py`.
- The migration ledger moved from the public schema into `part11.schema_migration`.
