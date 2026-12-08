# Changelog

## Unreleased

- Added `apps/em_trending`, a demonstration EM trending app on the core (FastAPI, no
  JavaScript), with a stand-in identity provider, three months of generated data, a scripted
  end-to-end scenario and 16 tests that drive it over HTTP against PostgreSQL. The core itself
  is unchanged.

## 0.10.0 (red-team round 6)

Round 6 attacked 0.9.0 from four angles: the application role, API and concurrency;
superuser catalog edits, the regulated-table rules and change control; regressions and
realistic environmental monitoring use, including upgrades; and an internal FDA-style review
of the documentation and evidence. Every confirmed finding was reproduced before it was fixed
and has a regression test (tests/test_round6_regressions.py). Database fixes ship as migration
010.

All four round-6 suites were rerun against 0.10.0. Ten of the 56 attack tests still pass:
two whose behaviour is now bounded (`verify` over a stalled connection and a schema change
waiting behind a reader end at their deadline and lock timeout; the attacks watched for less
time than either), seven whose behaviour is documented rather than changed (prepared
transactions, `REASSIGN OWNED`, the CONCURRENTLY scanner with standard_conforming_strings off,
the extra expression types, the per-statement timeout, the non-superuser upgrade step and
remediating soft-deleted records), and one that only confirmed correct behaviour. Six tests the agents marked as
behaviour to keep now fail by design: a token with an invisible character is refused at
authentication, signing inside an open audited block is refused at once, column renames are
refused, a disabled foreign key trigger is refused by the rules rather than by attribution,
and two tests expected the 0.9.0 migration list or opened two audited blocks in one thread.

| Severity | Source | Finding | Fix |
| --- | --- | --- | --- |
| High | Catalog and rules | A value changed behind the controls could be absorbed by an attributed column rename and rebaseline, done twice; a tampered version number could be rebaselined too. | Column renames refused (P1303); value-change detection and rebaseline compare the version; a rebaseline refuses a record that both lost and gained columns. |
| High | Catalog and rules | In replication mode foreign keys are not enforced: a removed signature meaning hid signatures from review, and dangling references were accepted, with every check clean. | Foreign key triggers must be enabled; dangling references, replication-mode defaults and signatures with unconfigured meanings are reported; such signatures stay listed. |
| High | Catalog and rules | One catalog edit could repoint PostgreSQL's internal foreign key trigger at user code, hide a user trigger as internal, rename a rule to `_RETURN`, or switch off immediate uniqueness of the primary key, with every check clean. | Internal triggers must be enabled built-in foreign key triggers firing after each row; no rule of any name; unique indexes must enforce immediately unless deferrable. |
| Medium | Catalog and rules | The built-in fingerprint missed operator negators and default operator classes, and a user-defined default operator class for an allowed type could run user code in a CHECK. | Fingerprint uses SHA-256 and covers negators, commutators, default flags and collations; non-built-in default operator classes for built-in types are refused and reported. |
| Medium | Catalog and rules, regressions | Expressions could depend on the session: `age`, zone abbreviations, SQL value functions, point through its element type, and date arrays converted to text. | Defaults and other expressions are judged separately; each text conversion is judged by its own input and result types; only true arrays are admitted by element type. |
| Medium | Catalog and rules | A schema change rewriting record IDs passed the value-change refusal. | A row whose ID has no history counts as changed (P1307). |
| Medium | Catalog and rules | CLUSTER or REINDEX raised a permanent false structure alarm. | Indexes are recorded in a stable order. |
| Medium | Internal FDA-style review | An attributed schema owner could rewind the chain state, and the independent verifier missed it. | The chain state can only advance by one, to the entry just written; both verifiers check it against the newest entry. |
| Medium | Internal FDA-style review | A database that is not UTF8 installed cleanly and broke the character rules. | Refused by the migration runner (and migration 010). |
| Medium | Internal FDA-style review | The documented expression types did not match the code, and seven requirement phrases had no test. | The list is published and checked against the code by a test; tests added. |
| Medium | Application | Without a `part11_verify` role, EXECUTE grants on the verification functions, even to PUBLIC, went unreported. | No grant is exempted when the role is missing. |
| Low | Application | A reader holding a table blocked a schema change that held the audit-trail lock, stalling every writer indefinitely. | Audited transactions wait at most 30 seconds for any lock unless the caller sets a limit; idle timeouts required for every reading role. |
| Low | Application | Signing inside an open audited block hung for 30 seconds, then failed with a server error after the signature committed. | A second audited transaction in the same thread or task is refused at once (422); an idle timeout is 422. |
| Low | Application | `verify` could hang indefinitely on a stalled connection, and an invalid timeout option crashed it with exit 1. | Overall deadline (60 minutes), connect timeout and keepalives; unusable options exit 2. |
| Low | Application | A token whose user ID held an invisible character was accepted, and signing then failed with a server error. | Such tokens are refused at authentication; signing maps the error to 422. |
| Low | Application | Pipeline mode falsely reported COMMIT or ROLLBACK sent as SQL. | Refused at entry with an accurate message. |
| Low | Application, regressions, catalog | `DROP STATISTICS`, `ALTER SEQUENCE ... OWNED BY NONE` and `RESTART`, the core schema's owner and comment, and statistics created in pg_catalog escaped change control or the rules. | All attributed and audited, and held to the rules. |
| Low | Application | A prepared transaction could hold the audit-trail lock after its session ended. | `max_prepared_transactions = 0` is a deployment requirement; `verify_deployment` warns. |
| Low | Regressions | An accepted upgrade problem could be reintroduced after its object was dropped, or covered a new object with the same problem. | Problems name their object; drops record the accepted problems that remain. |
| Low | Regressions | A numeric conversion beside a timestamp was falsely refused. | Each conversion judged by its own types. |
| Low | Regressions | The 0.9.0 library against an unmigrated database failed with a server error. | A clear error, 503 in the API, and the upgrade order documented. |
| Low | Regressions, review | `grant_verification_role` refused with P0001. | P1308. |
| Low | Regressions | The non-superuser upgrade step and remediation of soft-deleted records were undocumented. | Documented (README, "Upgrading"). |
| Low | Catalog and rules | A role rename raised a false structure alarm; a dollar-quote tag with a non-ASCII letter caused a false refusal. | Owner recorded by object ID; tags read as PostgreSQL reads them. |
| Low | Internal FDA-style review | Wording: the statement timeout described as per check, `verify_deployment` items, 11.50 and 11.70 under Subpart C, 11.100(c)(2) missing, known limits missing from 11.10(a) and (e), clock synchronization, three mis-tagged tests, a mis-cited requirement, and the location of the 0.9.0 JWKS test. | Corrected. |
| Low | Internal FDA-style review | Observations: MD5 in the fingerprint, untagged tests missing from the trace, a usage example logging in as the owner, performance figures without evidence. | SHA-256; untagged tests listed under "(no requirement)"; example uses SET ROLE; figures labelled as development measurements. |
| Low | Found while fixing | A superuser who redefined integer addition made the rules check loop forever. | While built-ins differ from their baseline the rules are not checked (reported) and schema changes are refused (P1309). |
| Low | Found while fixing | The audit-trail lock could be taken without attribution, and `psycopg.Rollback` inside a block was reported as success. | Attribution required; reported as not saved. |

Documented rather than changed: the schema owner can still write a consistent signature with
ordinary writes; PostgreSQL 16 fires no event trigger for `REINDEX` or `REASSIGN OWNED`; a
rebaseline accepts the values of newly added columns as found; the CONCURRENTLY scanner assumes
standard_conforming_strings is on.

Behaviour changes: column renames on regulated tables are refused; defaults are judged apart
from other expressions; audited transactions wait at most 30 seconds for a lock; a second
audited transaction in the same thread is refused; pipeline mode is refused; the database must
use UTF8; dropping a statistics object needs attribution where regulated tables exist; tokens
whose user ID the audit trail would refuse are refused; `verify` has a 60-minute deadline.

## 0.9.0 (red-team round 5)

Round 5 attacked 0.8.0 from six angles: the application role and API, superuser catalog
edits, the regulated-table rules, regressions in the 0.8.0 code, concurrency and failure
modes, and an internal FDA-style review of the documentation and evidence. Every confirmed
finding was reproduced before it was fixed and has a regression test
(tests/test_round5_regressions.py; the JWKS outage test is in tests/test_round4_regressions.py). All six round-5 attack suites were then rerun against
0.9.0. Every attack fails except one whose premise changed: `verify` still waits for a lock
held by the application role, but for at most 30 seconds before exiting with status 2 (the
attack watched for 8 seconds). Every test the agents marked as behaviour to keep passes,
except one that needed two audited writers to deadlock, which the new lock order prevents;
the 503 answer to a deadlock is covered by a regression test instead. Database fixes ship as
migration 009.

The main changes are allowlists in place of denylists (expression functions, types and
privileges), verification that holds one table lock at a time under its own read-only role,
and a lock order that makes audited writers queue instead of deadlocking.

| Severity | Source | Finding | Fix |
| --- | --- | --- | --- |
| High | Superuser | Setting `relchecks`, `relhastriggers` or `relhasindex` to zero in `pg_class` silently disabled a regulated table's constraints, triggers or indexes, and every check stayed clean. | The control check compares the cached catalog flags of regulated and core tables with the catalog. |
| High | Rules | `pg_input_is_valid` (through a domain) and `satisfies_hash_partition` could run user code from a CHECK constraint. | Expression functions now come from an allowlist of immutable built-ins; anything else is refused by name. |
| High | Rules (superuser) | A built-in function redefined in place, or with its volatility changed, defeated the expression rules without detection. | A fingerprint of the built-in functions, operators, casts, types, operator classes, access methods and languages is recorded in the audit trail and compared by the control check (CORE-SYS-012). |
| Medium | Rules | Text search configurations and dictionaries named at run time (`regconfig`, `regdictionary`) escaped change control. | Types in expressions are limited to the column-type allowlist. |
| Medium | Rules | `CREATE TABLE ... INHERITS`, `ATTACH PARTITION` and `ALTER EXTENSION ... ADD TABLE` pulled a regulated table into inheritance, partitioning or an extension without attribution, and a child table's rows could be signed. | Refused after every command, attributed or not; signing reads only the table itself. |
| Medium | Rules | `ALTER COLUMN ... TYPE ... USING` rewrote recorded values with no record-level audit; an approved precision change left a permanent alarm. | A schema change that alters any stored value's text is refused (P1307); widening is still allowed. |
| Medium | Concurrency | Index changes that take weak locks (rename, fillfactor) raised false structure alarms in 310 of 537 checks. | Change control locks the regulated table before recording its structure. |
| Medium | Concurrency, regressions | Verification held every table lock until it ended, so it deadlocked with two-table schema changes and stalled writers. | The library checks one table per statement on autocommit connections. |
| Medium | Concurrency | A table dropped while verification waited produced a syntax error (a bare OID in `LOCK TABLE`), and the command-line tool exited 2. | Tables are locked by qualified name, a missing table is skipped, and the database-wide checks run last so the drop is reported in the same run. |
| Medium | Regressions | A read-only identity could not run verification without granting privileges that the control check then reported. | A `part11_verify` role with exactly the grants verification needs, accepted by the privilege allowlist. |
| Medium | Regressions | Tables registered under 0.7.0 with types that 0.8.0 refuses were reported forever and every change to them was refused. | Their existing problems are accepted in the audit trail at upgrade (still reported); changes that add no new problem are allowed; remediation documented (README, "Upgrading"). |
| Medium | Regressions | An attributed `DROP TABLE` of a regulated table was accepted and then reported forever. | Dropping a regulated table or its core triggers is refused (P1303): records must be retained. |
| Medium | Internal FDA-style review | The trace file could not show what ran: a 2-test run produced the same header as a full run. | The header records pytest arguments, collected, deselected and run counts, untagged tests, exit status, installed version and import location; requirements with no executed test are listed as "not run". |
| Medium | Internal FDA-style review | CI evidence always showed an unclean working tree. | Build outputs and trace files are ignored by git. |
| Medium | Internal FDA-style review | Ten requirement phrases had no test, and five tests were tagged with requirements they do not evidence. | Tests added for each phrase; tags corrected. |
| Medium | Internal FDA-style review | 11.10(g) was marked Implemented (software) although role checks run in the application, and the README said `verify_records` detects forged signatures, which owner forgeries pass. | 11.10(g) is Partial; the README states what reconciliation detects and points to the known limit. |
| Low | Application | `ROLLBACK` followed by another statement, `ROLLBACK AND CHAIN` and `COMMIT AND CHAIN` inside an audited block were reported as success. | The block confirms at its end that it is still in the transaction it attributed. |
| Low | Application | During an identity provider outage, every token with an unknown key ID triggered a key-set fetch. | Every fetch goes through the 60-second limiter, with a 5-second timeout, and the last good key set stays in use. |
| Low | Application | A lock held by the application role made `verify` wait indefinitely. | Lock timeout (30 s) and statement timeout (15 min), exit 2. |
| Low | Application | With `standard_conforming_strings` off, the `CONCURRENTLY` refusal and the expression rules could be skipped. | Every core function pins the setting, and the control check reports any that does not. |
| Low | Concurrency | Registration under REPEATABLE READ or SERIALIZABLE checked a stale snapshot. | Registration runs only in READ COMMITTED (P1306). |
| Low | Concurrency | A lock timeout in an audited write surfaced as a server error. | 503 with Retry-After, with statement timeouts; control refusals 409 and invalid attribution 422. |
| Low | Rules | Statistics objects on expressions could run user functions outside change control. | Statistics may cover plain columns only and are change-controlled, as are sequences owned by regulated tables. |
| Low | Regressions, rules | An index build was refused when a comment, quoted name or string contained "concurrently". | Comments, quoted identifiers and literals are removed before the check. |
| Low | Regressions | A jsonb change from SQL NULL to the JSON literal `null` was recorded as no change. | The JSON literal `null` is refused in jsonb columns (P1111). |
| Low | Regressions | The command-line tool failed every run where the database's default isolation was not READ COMMITTED. | It sets READ COMMITTED itself. |
| Low | Internal FDA-style review | A non-superuser schema owner could change the chain state and the migration ledger without attribution, and the ledger was never checked. | Guard triggers (P1112, attribution required) and a ledger check in `verify`. |
| Low | Internal FDA-style review | A 0.6.0 database was upgraded silently although upgrades start at 0.7.0; PostgreSQL 16 was required but not enforced. | Both refused by the migration runner. |
| Low | Internal FDA-style review | `record_history` and `record_signatures` failed under DateStyle 'SQL, DMY'. | Binary result formats. |
| Low | Internal FDA-style review | Wording: constraints "not expected to fire" (configuration tables use them), an undefined matrix status, 11.50(a) without its client configuration, the 0.8.0 count of attacks still reproducing (five, not four), the "FDA audit" label, and an incomplete list of invisible characters. | Corrected, including the unsafe-character list (soft hyphen, Hangul fillers, tag characters and other default-ignorables). |
| Low | Found while verifying | Two audited writers crossing two records, or a writer and a signer, could deadlock through the audit-trail lock. | Audited transactions and signatures take the audit-trail lock before any other. |
| Low | Found while verifying | A broad but legitimate schema using `AT TIME ZONE` was refused. | `timezone`, `age`, `array_length` and `cardinality` added to the allowlist. |
| Observation | Application | An out-of-range chain position hint failed the write with a non-P1 error. | The hint is used only when valid; otherwise the chain state is read normally. |

Documented rather than changed: the schema owner can still write a consistent signature with
ordinary writes (characterized by a test); PostgreSQL 16 fires no event trigger for
`REINDEX CONCURRENTLY`; registration resets a table's privileges; a superuser can edit the
system catalogs in ways no in-database check can fully rule out.

Behaviour changes: regulated tables cannot be dropped; schema changes that alter recorded
values are refused; expressions use an allowlist; jsonb columns refuse the JSON literal null;
registration runs only in READ COMMITTED; audited transactions take the audit-trail lock when
they begin; verification should run under a `part11_verify` member.

## 0.8.0 (red-team round 4)

Round 4 attacked 0.7.0 from five angles: the application role and API, superuser detection,
regressions in the 0.7.0 code, concurrency and failure modes, and a fresh internal FDA-style
review of the documentation. A non-superuser schema owner was tested directly. Every confirmed finding was
reproduced before it was fixed, has a regression test (tests/test_round4_regressions.py,
tests/test_nonsuperuser_owner.py), and the round-4 attack suites were rerun against the fixes.
Every attack now fails except five whose behaviour is documented rather than changed:
upgrading from 0.6.0 (no longer supported), the deadlock between a two-table schema change and
a writer, how long a rebaseline holds the chain lock, the 60-second clock allowance on a
token's authentication time, and the schema owner's consistent signature forgery. (Corrected
in 0.9.0; this entry originally said four.) Database fixes ship as migration 008.

The main change is narrower scope. Most findings came from features that could not be fully
controlled, so a regulated table now accepts only what can be audited exactly and changed only
under change control (README, "Regulated-table rules").

| Severity | Source | Finding | Fix |
| --- | --- | --- | --- |
| High | Superuser | The structural baseline was read from an unchained registry column: a superuser could drop a CHECK, move the baseline, and leave every check clean. | The baseline comes only from hash-chained registration, baseline and DDL entries; 0.8.0 baselines every registered table in the chain. |
| High | Internal FDA-style review | EXECUTE grants on core functions to roles other than PUBLIC (for example `write_audit` to the application role) went unreported. | Function, table, column, schema and default privileges checked against an allowlist, plus the attributes of roles holding `part11_app`. |
| High | Regressions | Quoted registered names (mixed case, reserved words, spaces) raised a permanent false "renamed" alarm. | Names compared in quoted form. |
| Medium | Superuser | Column-level grants on regulated and core tables went unreported. | Included in the privilege allowlist. |
| Medium | Application | Array and json columns recorded some value changes as no change; the review screen rounded numbers. | Only exactly recordable types are accepted; audited JSON is compared as text and reviewed with exact decimals. |
| Medium | Application, internal FDA-style review | `PGSERVICE` bypassed the TLS requirement before the post-connect check could run. | Refused before connecting, with malformed connection strings. |
| Medium | Internal FDA-style review | Domain changes escaped change control. | Domains, enums and other user-defined types are refused on regulated tables. |
| Medium | Found while fixing | A custom operator, a non-built-in collation, a function a superuser created in pg_catalog, or a built-in that runs arbitrary SQL (`query_to_xml`) or changes the session (`set_config`) could hide code in a constraint or default. | Expressions are read from their parsed trees and may use only built-in, non-volatile objects (with a short list of value generators). |
| Medium | Regressions, concurrency | An attributed configuration key rename left a permanent false alarm. | Key renames refused (P1304); delete and re-add instead. |
| Medium | Regressions | `CREATE`/`DROP INDEX CONCURRENTLY` could never be attributed and left half-built or half-dropped indexes. | Refused before they start (P1305), by a third event trigger. |
| Medium | Regressions | After an approved change of the id column's type, open sessions failed every write. | Triggers read the record ID without typed references. |
| Medium | Concurrency | Registration checked the table before locking it, so a concurrent change could register a table without a primary key. | Lock first, then check. |
| Medium | Concurrency | An index named with " ON " could be dropped without attribution. | Exact name match. |
| Medium | Concurrency | Signing read the re-authentication window before its locks, so a tightened window committed while it waited did not apply. | All configurable rules are read after the locks. |
| Medium | Concurrency | Verification waiting on an approved table rewrite reported every record as deleted, and attributed DDL mid-check raised false structure alarms. | Verification locks each table, reads it with a fresh snapshot, and runs only in READ COMMITTED (P1401). |
| Medium | Superuser (reassessed) | A precision change (0.10 to 0.100) behind the controls passed reconciliation, because jsonb treats the values as equal. | All audited JSON comparisons use exact text. |
| Medium | Regressions | 0.6.0 databases with a re-registered name could not upgrade, contradicting the upgrade claim. | Upgrade support now starts at 0.7.0, with a retained upgrade test. |
| Medium | Internal FDA-style review | "Tested with a non-superuser owner" and "0.6.0 upgrades cleanly" had no retained tests. | tests/test_nonsuperuser_owner.py and an upgrade test from 0.7.0. |
| Low | Concurrency | Bulk writes in one transaction cost O(N²) (12,000 rows took 7.7 s). | The chain position is read directly within a transaction: 16,000 rows take 4.2 s, linearly. |
| Low | Concurrency | `COMMIT` or `ROLLBACK` sent as SQL inside an audited block was reported as success. | Reported as an error. |
| Low | Concurrency | Rows committed while registration waited could never be reconciled. | Tables must be empty when registered. |
| Low | Concurrency | Audited writes that hit a deadlock or serialization failure surfaced as server errors. | 503 with Retry-After, as for signing. |
| Low | Application | NUL or unpaired surrogates in signature fields caused server errors; bidirectional and line-separator characters were accepted. | One definition of unsafe text, the same in Python and the database, applied to attributions, reasons, record IDs and signature fields. |
| Low | Regressions | Text IDs over 256 characters could be written but never signed. | Record IDs limited to 256 safe characters at write time (P1109). |
| Low | Regressions | The README usage example failed; the CLI crashed on a malformed DSN. | Example fixed and executed by a test; exit 2. |
| Low | Internal FDA-style review | Reason and actor limits raised raw constraint errors (23514), contradicting "every control refuses with P1xxx". | P1101 and P1110 raised first; table constraints are a backstop. |
| Low | Internal FDA-style review | Trace provenance never recorded a clean tree; dependency versions were missing. | Fixed, and dependency versions recorded. |
| Low | Internal FDA-style review | Wording overstated or misstated behaviour: the re-authentication window, authentication time versus issue time, the WWW-Authenticate example, `verify_deployment` coverage, matrix statuses (11.70 was marked Implemented). | Corrected; matrix status key defines every status used; 11.70 is Partial. |
| Low | Internal FDA-style review | Eight requirement phrases had no test; three tests were weaker than their tags. | Tests added; the primary-key test now uses PostgreSQL's scan counters; isolation tests require the serialization error. |
| Observation | Application | Unknown JWT key IDs made the service refetch the identity provider's key set on every request. | At most one refetch per 60 seconds. |

Documented limits confirmed in this round, not changed: the schema owner can still write a
consistent signature with ordinary writes (now characterized by a test); a schema change
touching two regulated tables can deadlock with a writer, which PostgreSQL resolves within
about a second; a rebaseline holds the global chain lock for its whole run.

Behaviour changes: regulated tables can no longer be renamed (refused even when attributed);
registration needs an empty table; the types and expressions above are refused; the
application role must have USAGE on schemas holding regulated tables; verification runs only
in READ COMMITTED.

Upgrade path: databases at 0.7.0 upgrade to 0.8.0. A table whose structure already differed
from its audited state at upgrade keeps being reported until an attributed change records its
structure.

## 0.7.0 (red-team round 3)

Round 3 attacked 0.6.0 from five angles: the application role and API, superuser detection,
a non-superuser schema owner, upgrading live databases, and an independent code review.
The non-superuser owner agent was stopped by a safety check before testing, so that scenario
was tested directly. Every confirmed finding has a regression test that the attack now
fails (tests/test_round3_regressions.py); the round-3 attack suites were rerun against the
fixes. Database fixes ship as migration 007.

| Severity | Source | Finding | Fix |
| --- | --- | --- | --- |
| High | Superuser | A custom CHECK helper calling a second helper could be subverted by swapping the inner one, invisible to every check. | Regulated tables may depend only on built-in and core functions: refused at registration and at DDL time, and reported by the control check. |
| High | Code review | Configuration changed behind the controls (for example deleting separation-of-duties rules) went unnoticed; seed configuration was never audited. | Seed configuration baselined in the audit trail; configuration reconciled against its newest audited state. |
| Medium | Application | Two tables could share a registered name (dotted names, or drop and recreate), sharing history and signatures. | Names are quoted identifiers, unique, and never reused once they have history. |
| Medium | Upgrade | A signature on a version created by an approved rebaseline never verified. | Rebaselined content counts as audited content for verification. |
| Medium | Code review | Dropping an index on a regulated table was detected but not change-controlled. | Index drops resolved through the audited structure and controlled. |
| Medium | Owner (direct test) | The schema owner can forge an audit entry or signature with ordinary writes, undetectable in the database; the docs called this detectable. | Known limits corrected; deployment requirements state the external control; `verify_deployment` warns on owners that can log in or are superusers. |
| Low | Application, code review | Malformed record IDs, out-of-range versions or unknown tables caused server errors when signing. | Validated and rejected as signature refusals. |
| Low | Application | Unlogged tables and money columns could be registered. | Refused. |
| Low | Code review | Registering a table left no audit entry. | Registration requires attribution and is audited. |
| Low | Code review | The migration runner accepted a database migrated by a newer version. | Refused. |
| Low | Code review | The CLI exited 1 for refused or failed connections; chain problems were reported twice. | Exit 2; anchors no longer repeat the chain check. |
| Low | Code review | Signing scanned the whole table; the independent verifier loaded the whole trail into memory. | Primary-key lookup; streaming server-side cursor. |
| Low | Code review | The effective schema was hard to reconstruct from layered migrations. | docs/SCHEMA_SNAPSHOT.sql, generated and checked by a test. |
| Low | Code review | Packaging and CI gaps: sdist could not run its tests; CI tested one Python on an editable install; trace evidence lacked provenance. | sdist includes tests and docs; CI builds and installs the wheel on Python 3.11 to 3.13 against pinned PostgreSQL 16.6 with lint; the trace records version, commit, environment and cleanup failures. |

Upgrade path: databases at 0.6.0 upgrade cleanly. Data written by pre-0.6.0 development
releases in non-UTC sessions does not reconcile after upgrade; those releases were never
deployed, and 0.6.0 is the earliest supported upgrade source.

## 0.6.0 (red-team round 2)

A second swarm of five independent agents attacked 0.5.0: DDL change-control evasion,
verifier evasion, regressions in the new code, concurrency and failure modes, and a fresh
internal FDA-style documentation review. Two agents were stopped before running tests; their concerns were
then reproduced directly. Every confirmed finding has a regression test that the attack now
fails (tests/test_round2_regressions.py). Database fixes ship as migration 006.

| Severity | Finding | Fix |
| --- | --- | --- |
| High | Marking `write_audit` STRICT silently disabled DDL change control and audit writes; the manifest did not notice. | Callers never pass SQL NULL; STRICT core functions are reported; the manifest fingerprints full function definitions. |
| High | Dropped constraints and indexes, and other structural changes made outside change control, were undetected. | Structural fingerprint of every regulated table, compared with its last audited state (CORE-SYS-010). |
| High | Replacing a non-core helper function used by a regulated table's CHECK constraint was invisible to every check. | The structural fingerprint includes the bodies of non-core functions the table depends on. |
| High | An unrelated slow transaction made genuine signatures fail verification permanently. | Signing takes the chain position and the signing time after its locks, so the signature and its audit entry agree. |
| High | `rebaseline_table` could launder data edited behind the controls. | Rebaseline is refused unless the only differences are added or removed columns. |
| Medium | A same-named event trigger with a tag filter, or a core trigger pointed at a no-op, passed the control check. | Event triggers and core triggers are checked by function and events, and fingerprinted in the manifest. |
| Medium | The TLS requirement could be bypassed with `hostaddr`, environment variables or a service file. | All host sources checked; service files refused; encryption confirmed after connecting. |
| Medium | The independent chain check raised false tamper alarms while the application was writing. | It reads the chain state first and checks entries up to it. |
| Medium | A missing or emptied anchor store verified as clean; connection failures exited 1, not 2. | Both are now errors with exit status 2. |
| Medium | Catching a database error inside an audited transaction silently lost earlier writes while reporting success. | `audited_transaction` raises when the transaction has failed. |
| Low | Drops on tables with quoted names escaped change control; core relations could be given row level security; the migration ledger was mutable. | Drops resolved from structured addresses; core relations checked; ledger append-only. |
| Low | Overlong comments or usernames caused server errors; deadlocks surfaced as server errors. | Rejected as signature rejections; conflicts reported as retryable (HTTP 503). |
| Low | `auth_time` as a string or float was normalized; the Okta client allowlist rejected every Okta token. | Only positive integers accepted; Okta's `cid` claim supported. |

Documentation corrected: requirements no longer claim the database refuses every
session-level attribution or that the schema owner cannot forge signatures; matrix statuses
for 11.10(d), (e) and (h) corrected; operational limits (chain lock, retries, throughput)
documented; the test superuser requirement stated.

## 0.5.0 (change control and scheduled verification)

| Severity | Finding | Fix |
| --- | --- | --- |
| High | Schema changes on regulated tables and the core (disabling a trigger, renaming, altering or dropping columns, dropping controls, replacing core functions) left no record of who made them or why. | Migration 005 adds event triggers: such DDL must be attributed with a reason, is audited as a DDL entry, and is rolled back otherwise. Migrations attribute themselves (CORE-SYS-008). |
| Medium | Detection depended on someone remembering to run six separate checks. | `python -m part11core verify` runs all checks with a JSON report and alertable exit status; `python -m part11core anchor` appends anchors (CORE-SYS-009). |

Tests that simulate a superuser now switch off DDL change control first, as a real attacker
would; legitimate test schema changes run under attributed change control.

## 0.4.0 (FDA-style audit and red-team hardening)

Two reviews of 0.3.1: a clause-by-clause audit against 21 CFR Part 11, then five independent
red-team agents (audit trail tampering, electronic signatures, identity and API, database
privilege escalation, and a documentation audit). Every finding below was reproduced with a
working attack before it was fixed, and each has a regression test that the attack now fails.
Fixes ship as new migrations 003 and 004, so the migration ledger shows exactly what changed.

### Findings fixed

| Severity | Source | Finding | Fix |
| --- | --- | --- | --- |
| Critical | Red team (privilege escalation, signatures) | The application role could make `record_signatures` run its own code with the schema owner's privileges through a temporary view, then forge audit entries that verified clean, hard-delete records and disable controls without trace. | Privileged functions run dynamic SQL only on registry-resolved tables; the application role can no longer create temporary objects; no core function is executable by PUBLIC (004). |
| High | Audit | One login could be used for any number of signatures (11.200(a)(1)). | One signature per authentication event, in whole seconds (003, 004). |
| High | Audit | Signing failed open if its settings were deleted or invalid. | Signing is disabled until settings are valid (003). |
| High | Audit | Application-only tokens and ID tokens were accepted as users. | Only delegated user access tokens with the required scope (CORE-IAM-006). |
| High | Audit | A superuser who recomputed every hash after an edit passed the chain check. | External anchoring with independent recomputation in Python (CORE-AUD-009, CORE-AUD-012). |
| High | Audit | Controls could be bypassed with `session_replication_role = replica`. | All control triggers fire ALWAYS (003). |
| High | Red team (audit trail, documentation) | Attribution could be set for a whole session or through connection options and carried into later transactions. | The database requires a transaction ID stamp set in the current transaction (004). |
| High | Red team (signatures, documentation) | Two simultaneous signings let one person both review and approve a version. | Signing locks the record row, serializing signers (004). |
| High | Red team (audit trail) | Data changed behind the controls, or by DDL, was never checked against the audit trail. | `verify_records` reconciles live data with the audit trail; `rebaseline_table` records approved schema changes (CORE-AUD-011). |
| High | Red team (audit trail) | A superuser could swap the database verifier or hash function to hide an edit. | Independent chain verification in Python and a shipped function fingerprint manifest (CORE-AUD-012, CORE-SYS-006). |
| High | Red team (documentation) | The schema owner could insert a signature directly, without disabling any trigger. | Signatures can be inserted only through `sign_record`; owner trust boundary documented (004). |
| Medium | Red team (signatures) | Signature verification depended on the reader's time zone, and a float tamper could be hidden by the reader's display settings. | All rendering and hashing functions pin their session settings (CORE-SIG-011). |
| Medium | Red team (audit trail) | A deleted signature was not detected. | `verify_records` checks signatures against SIGN entries in both directions. |
| Medium | Red team (audit trail) | A numeric record ID could be changed by reformatting (1 to 1.000). | IDs compared by text form; only types with one text form can be registered (004). |
| Medium | Red team (documentation, signatures) | Renaming a regulated table split its history and detached signatures. | Audit entries use the registered name; renames are reported (CORE-REC-006). |
| Medium | Red team (documentation) | Registry rows could be deleted to hide removed controls. | Registry is append-only; audited tables that lose registration are reported. |
| Medium | Red team (identity) | An attacker-chosen JWT `kid` could forge lines in the security log. | Logged text is escaped (CORE-SYS-004). |
| Medium | Audit | `register_table` accepted tables whose id was not the primary key. | Structure, types, inheritance and temporary tables all checked (CORE-REC-005). |
| Low | Red team (audit trail) | Control characters in actor or reason could shift the hash field boundaries. | Control characters refused in Python and by database constraints. |
| Low | Red team (identity) | Malformed claims (padded actor, odd role shapes, `idtyp: "App"`, non-numeric `auth_time`) were normalized or crashed with a 500. | Refused as authentication failures; unexpected role shapes grant nothing. |
| Low | Red team (identity) | 403 responses named the required role. | Generic 403 body; detail goes to the security log. |
| Low | Red team (documentation) | Gaps in entry IDs created through the chain state went unreported. | Chain verification requires consecutive IDs from 1. |
| Low | Red team (documentation) | Remote database connections could be unencrypted. | The API requires TLS for any non-local database host (CORE-SYS-007). |

### Documentation corrected

- REQUIREMENTS.md now lists every tested requirement (42), and a test fails if a requirement
  has no test or a test cites an undocumented requirement.
- Claims that overstated the controls were corrected: the README no longer says nothing can
  bypass them, the signing window states its clock-skew allowance, and CORE-SIG-003 no longer
  says the application enforces the window (only the database does).
- New docs/PART11_MATRIX.md maps every Part 11 clause to a control, a later increment, or a
  client obligation, so no clause is silently missing.
- Known limits now state the schema owner trust boundary, the anchoring window, the effect
  of schema changes, and the dependence on directory records for attributability.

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
