# 21 CFR Part 11 Compliance Matrix (part11-core 0.10.0, draft)

This matrix maps each Part 11 requirement to how part11-core addresses it, the requirement
IDs and tests that provide evidence, and what remains. It describes software controls only.
**part11-core is not validated, and no software alone makes a system Part 11 compliant.**
Compliance is established for a specific client system through that client's validation and
procedures.

Status key:

- **Implemented**: met by software controls in this version, with automated test evidence,
  and nothing outside the client's ordinary validation remains.
- **Implemented (software)**: the software part is met as above; the client's part is listed
  under Remaining and is verified in client validation.
- **Partial**: partly met in this version; the remainder is listed.
- **Planned**: a later build increment (see README build order).
- **Client**: a procedural or configuration obligation of the regulated company, outside the
  software.
- **Client module**: an obligation of the client-specific module built on the core, validated
  with that module.
- **Client / Planned**: partly a client obligation and partly a later build increment.
- **N/A**: not applicable under the stated assumptions.

Assumption: each deployment runs in the client's own cloud environment, with access
controlled by the client. It is therefore a **closed system** under 11.3(b)(4).

## Subpart B: Electronic records

| Clause | Requirement (summary) | Status | How it is addressed | Evidence | Remaining |
| --- | --- | --- | --- | --- | --- |
| 11.10(a) | Validation; ability to discern invalid or altered records | Partial | Altered records are discernible through the hash-chained audit trail, independent recomputation, external anchors, exact reconciliation of live data with the audit trail, signature verification, control checks and the function manifest. Regulated tables accept only types and expressions that can be audited exactly. Requirements are traced to automated tests, and every round of adversarial testing is recorded in CHANGELOG with its regression tests. | CORE-AUD-006, CORE-AUD-009, CORE-AUD-011, CORE-AUD-012, CORE-REC-005, CORE-SIG-004, CORE-SIG-005, CORE-SYS-003, CORE-SYS-006, CORE-SYS-009, CORE-SYS-010, CORE-SYS-012; `pytest --trace-out` | Formal validation per client: risk assessment, installation and operational qualification, and the client's acceptance. Known limit: an audit entry or signature written by the schema owner with ordinary writes, consistent with the chain, is not detectable inside the database (REQUIREMENTS.md, Known limits); database audit logging shipped to storage the administrators cannot change is the control, part of the deployment (increment 6) and verified in client validation. |
| 11.10(b) | Accurate and complete copies, human-readable and electronic | Partial | `record_history` returns a record's complete audit history and signatures in structured form. | CORE-AUD-010 | PDF and CSV exports (increment 5). |
| 11.10(c) | Protection of records throughout the retention period | Partial | No hard deletes; append-only audit trail and signatures; controls fire in every session mode. | CORE-REC-001, CORE-REC-004, CORE-AUD-004, CORE-SIG-008, CORE-SYS-003, CORE-SYS-005 | Backups by physical backup and point-in-time recovery, tested restores and retention configuration (increment 6); logical restore procedure (planned); client retention policy. |
| 11.10(d) | Limit system access to authorized individuals | Partial | Every request needs a valid delegated access token from the client's identity provider; roles come only from an explicit mapping; the application database role has least privilege. | CORE-IAM-001, CORE-IAM-002, CORE-IAM-004, CORE-IAM-006, CORE-SYS-002, CORE-SYS-003, CORE-SYS-005, CORE-SYS-007 | Session inactivity locking in client front ends; client: user provisioning, deprovisioning and periodic access reviews. |
| 11.10(e) | Secure, computer-generated, time-stamped audit trail; changes do not obscure prior information; retained and available for review | Partial | Database-enforced audit entries with user, server time, action, reason, and old and new values; append-only; versioned records; review function. | CORE-AUD-001 to CORE-AUD-012, CORE-REC-002, CORE-REC-003, CORE-REC-006, CORE-SYS-008 | Exports (increment 5); retention operations (increment 6); database audit logging of the schema owner, which alone detects an entry it writes with ordinary writes (REQUIREMENTS.md, Known limits; increment 6, verified in client validation). |
| 11.10(f) | Operational checks to enforce permitted sequencing | Partial | Signatures bind to the version shown; separation of duties between meanings; deleted records cannot change or be signed. | CORE-SIG-002, CORE-SIG-006, CORE-REC-003, CORE-SIG-009 | Configurable workflow engine (increment 4). |
| 11.10(g) | Authority checks | Partial | Roles come only from an explicit mapping, and each signature meaning requires a configured role. These role checks are enforced in the Python library and in client modules, not in the database. Database privileges restrict what the application role can do. | CORE-IAM-004, CORE-SIG-007, CORE-SYS-002, CORE-SYS-003 | Authority checks on workflow actions (increment 4); each client module enforces the role for every action and is validated with that module; client: role assignment procedures. |
| 11.10(h) | Device checks (validity of data input sources) | Client module | Not in the core, and not in the core's build order. | None | Each client module that imports data (for example EM instrument or LIMS imports) must validate its sources and hash imported files, and is validated with that module. |
| 11.10(i) | Training of developers, maintainers and users | Client / Planned | Not a software control. | None | Whaleback training records under its SDLC procedure (increment 8); client user training. |
| 11.10(j) | Written policies holding individuals accountable for signatures | Client | Not a software control. | None | Client policy. |
| 11.10(k) | Control over system documentation | Partial | Version control history, CHANGELOG, migration checksum ledger that blocks altered migrations, shipped function manifest, and attributed, audited change control for every schema change to regulated tables and the core. | CORE-SYS-001, CORE-SYS-006, CORE-SYS-008, CORE-SYS-010 | SDLC and document control procedure (increment 8); client document control. |
| 11.30 | Controls for open systems | N/A | Deployed as a closed system (see assumption). Database traffic over a network must use TLS regardless (CORE-SYS-007). | CORE-SYS-007 | Reassess if a deployment is ever an open system. |
| 11.50(a) | Signed records show printed name, date and time, and meaning | Implemented (software) | Each signature stores the printed name from the token, username, server timestamp and meaning; signing is refused without a printed name. | CORE-SIG-001 | Client: the identity provider issues the `name` and `auth_time` claims in access tokens (README, "Entra ID setup per client"), verified in client validation. |
| 11.50(b) | Those items are under the same controls as records and appear in human-readable form | Partial | Signatures are append-only and audited; `manifestation()` renders the human-readable form. | CORE-SIG-001, CORE-SIG-008 | Inclusion in PDF exports and screens (increment 5 and client modules). |
| 11.70 | Signatures linked to records so they cannot be excised, copied or transferred | Partial | SHA-256 content hash of the exact signed version; verification against the audited record content and the audited signature itself, compared as exact text. | CORE-SIG-004, CORE-SIG-005, CORE-SIG-011, CORE-AUD-011 | A signature written by the schema owner with ordinary writes cannot be detected inside the database (REQUIREMENTS.md, Known limits); it is detected only by database audit logging shipped to storage the administrators cannot change, which is part of the deployment (increment 6) and is verified in client validation. |

## Subpart C: Electronic signatures

| Clause | Requirement (summary) | Status | How it is addressed | Evidence | Remaining |
| --- | --- | --- | --- | --- | --- |
| 11.100(a) | Each signature unique to one individual, never reused or reassigned | Partial | Signer identified by the identity provider's immutable directory object ID. | CORE-IAM-003 | Client: no shared accounts; identity provider configuration. |
| 11.100(b) | Verify identity before establishing a signature | Client | Not a software control. | None | Client identity verification at account issuance. |
| 11.100(c)(1) | Certification to FDA that signatures are legally binding | Client | Not a software control. | None | Client letter to FDA before use. |
| 11.100(c)(2) | On request, further certification or testimony that a specific signature is legally binding | Client | Not a software control. The audit trail and `record_signatures` provide the record of who signed, when and with what meaning. | CORE-SIG-001, CORE-SIG-008 | Client procedure. |
| 11.200(a)(1) | Two distinct identification components; series and non-continuous signing rules | Implemented (software) | Every signature requires its own fresh interactive authentication at the identity provider, within 300 seconds by default (360 seconds with the clock allowance), and never reused. This is stricter than 11.200(a)(1)(i). | CORE-SIG-003, CORE-SIG-010 | Client: identity provider requires credential entry on `prompt=login`; front end forces re-authentication before signing (verified in client validation). |
| 11.200(a)(2) | Used only by genuine owners | Client | Not a software control. | None | Client policy and identity provider controls. |
| 11.200(a)(3) | Misuse requires collaboration of two or more people | Client | Not a software control. | None | Client identity provider administration (for example, no single administrator can reset and use a credential unobserved). |
| 11.200(b) | Biometric signatures | N/A | Not used unless the client's identity provider is configured for biometrics. | None | Reassess if biometrics are used. |

## Subpart C (continued), 11.300: Controls for identification codes and passwords

| Clause | Requirement (summary) | Status | How it is addressed | Remaining |
| --- | --- | --- | --- | --- |
| 11.300(a) | Unique ID and password combinations | Client | The identity provider manages credentials; part11-core never handles passwords. | Identity provider configuration. |
| 11.300(b) | Periodic checking, recall or revision of credentials | Client | Identity provider policy. | Client procedure. |
| 11.300(c) | Loss management for credentials and devices | Client | Identity provider. | Client procedure. |
| 11.300(d) | Safeguards against unauthorized use; detect and report attempts | Partial | Identity provider sign-in logs; part11-core logs failed authentication, refused authorization and refused signatures (CORE-SYS-004). | Log shipping and alerting (increment 6); client monitoring procedure. |
| 11.300(e) | Testing of devices that generate codes | Client | Identity provider or hardware token vendor. | Client procedure if hardware tokens are used. |

## Data integrity (ALCOA+)

| Attribute | How it is addressed |
| --- | --- |
| Attributable | Every change and signature carries a user ID in the current transaction (CORE-AUD-002). Through the API it is the stable directory ID from a validated token (CORE-IAM-003); DDL, configuration and migration entries carry the administrator or migration runner named in the attributed transaction. |
| Legible | `record_history` presents field-level changes in readable form (CORE-AUD-010); exports planned. |
| Contemporaneous | Timestamps come from the database server clock at the moment of change (CORE-AUD-007). Server time synchronization is part of the deployment. |
| Original | Prior values are preserved in the audit trail; records are versioned and never hard-deleted (CORE-AUD-001, CORE-REC-001). |
| Accurate | Database constraints, version checks on signing, exact (text) reconciliation of live data with the audit trail, column types that are recorded without loss, and tamper detection (CORE-SIG-002, CORE-AUD-006, CORE-AUD-011, CORE-REC-005). |
| Complete | Every regulated write is audited by triggers that fire in every session mode, regulated tables cannot be dropped or truncated, and live data is reconciled with the audit trail (CORE-AUD-001, CORE-REC-004, CORE-AUD-011, CORE-SYS-003). |
| Consistent | Gapless, hash-chained sequence of entries; verification results independent of session settings (CORE-AUD-006, CORE-SIG-011). |
| Enduring | Append-only storage; backups and retention in deployment (increment 6). |
| Available | Read access for review through `record_history`; exports planned. |

## Known limits

See REQUIREMENTS.md, "Known limits". In particular, a database superuser who rewrites the
chain and chain state together can conceal changes to entries newer than the most recent
anchor, and a later anchor would then record the altered state. Frequent anchoring, by a job
running under an identity separate from the database administrators, keeps that window
short.
