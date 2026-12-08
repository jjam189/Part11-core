"""Run the demonstration scenario end to end on a fresh database and capture what happened.

    python -m em_trending.scenario --admin-dsn "host=localhost user=postgres" --out run.json

Steps: install the core and the EM tables; load limits and locations; enter three months of
results as the technician (one with a transcription error); correct that error with a reason;
build and sign the November trend review (reviewer, then approver, each re-entering a
password); show the refusals the controls produce; verify everything; then tamper with a
result directly in the database, bypassing the application and its controls, and verify again.
"""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import asdict
from datetime import date, datetime

import psycopg

from part11core import review as core_review
from part11core.db import verify_audit_chain, audit_chain_head
from part11core.errors import AuthorizationError, ReauthenticationRequired, SignatureRejected
from part11core.integrity import verify_chain_independently
from part11core.signatures import record_signatures, sign_record

from . import seed, store, summary
from .demo_idp import DEMO_ACCOUNTS, DemoIdentityProvider
from .trends import classify

APP_LOGIN = "em_demo_app"
APP_PASSWORD = "em-demo-only"
MONTH = date(2026, 11, 1)
EVENT_TRIGGERS = ("part11_ddl_start_control", "part11_ddl_change_control", "part11_ddl_drop_control")


def _dsn(base: str, **overrides: str) -> str:
    params = psycopg.conninfo.conninfo_to_dict(base)
    params.update(overrides)
    return psycopg.conninfo.make_conninfo(**params)


def create_database(admin_dsn: str, name: str) -> str:
    with psycopg.connect(admin_dsn, autocommit=True) as admin:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.execute(f'CREATE DATABASE "{name}" ENCODING \'UTF8\' TEMPLATE template0')
        admin.execute(
            "DO $$ BEGIN "
            f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_LOGIN}') THEN "
            f"CREATE ROLE {APP_LOGIN} LOGIN PASSWORD '{APP_PASSWORD}'; END IF; "
            "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'part11_app') THEN "
            "CREATE ROLE part11_app NOLOGIN; END IF; END $$")
        admin.execute(f"GRANT part11_app TO {APP_LOGIN}")
    return _dsn(admin_dsn, dbname=name)


def _jsonable(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def run(admin_dsn: str, database: str = "em_demo") -> dict:
    t0 = time.monotonic()
    owner_dsn = create_database(admin_dsn, database)
    app_dsn = _dsn(owner_dsn, user=APP_LOGIN, password=APP_PASSWORD)
    idp = DemoIdentityProvider()
    validator = idp.validator()
    tech_acct, reviewer_acct, approver_acct = DEMO_ACCOUNTS

    def login(account, auth_time=None):
        return validator.validate(idp.issue(account, auth_time=auth_time))

    log: list[dict] = []

    def note(step: str, detail: str, outcome: str = "done"):
        log.append({"step": step, "detail": detail, "outcome": outcome})

    with psycopg.connect(owner_dsn) as owner:
        store.install(owner, actor="dba@suite2.example")
    note("Install", "Core migrations applied; em_location, em_limit, em_result and em_review registered as regulated tables")

    tech, approver = login(tech_acct), login(approver_acct)
    with psycopg.connect(app_dsn) as conn:
        store.load_reference_data(conn, approver.actor)
        note("Reference data", f"{len(store.LIMITS)} limits and {len(store.LOCATIONS)} sampling locations loaded by Alex Romero")

        sessions, typo = seed.generate()
        for session in sessions:
            store.add_results(conn, tech, session)
        typo_id = store.add_results(conn, tech, [typo])[0]
        note("Data entry", f"{sum(map(len, sessions)) + 1} results entered by Maria Chen, "
                           f"including {typo.location_id} on {typo.sampled_at:%b %d} entered as {typo.cfu} CFU")

        # The technician spots the transcription error against the worksheet and corrects it
        reason = "Transcription error: plate reading worksheet EM-WS-1124 shows 41 CFU; entered as 410"
        store.correct_result(conn, tech, typo_id, 1, seed.TYPO[3], typo.organism, reason)
        note("Correction", f"{typo.location_id} corrected from {typo.cfu} to {seed.TYPO[3]} CFU with reason: {reason}")

        # A correction without a reason is refused by the core
        try:
            store.correct_result(conn, tech, typo_id, 2, 40, typo.organism, "")
            note("Correction without a reason", "accepted", "FAILED: should have been refused")
        except Exception as exc:
            note("Correction without a reason", str(exc).splitlines()[0], "refused")
            conn.rollback()

        # QA builds the November review from the data as it stands
        reviewer = login(reviewer_acct)
        all_readings = store.readings(conn)
        conn.rollback()   # end the read transaction; audited writes must start from idle
        month_summary = summary.build(all_readings, MONTH)
        rid = summary.review_id(MONTH)
        conclusion = ("Room 202 shows a rising trend on the gowning bench; investigation EM-INV-2611-02 opened, "
                      "cleaning and gowning practice under review. The Grade A glove result and the Bacillus cereus "
                      "recovery on the Room 201 floor are covered by deviation DEV-2611-07. "
                      "The Room 203 corridor air result was a transcription error, corrected with a reason.")
        start, end = summary.month_bounds(MONTH)
        store.create_review(conn, reviewer, rid, start, end, month_summary, conclusion)
        note("Review record", f"{rid} created by Sam Patel with {len(month_summary['excursions'])} excursions "
                              f"and {len(month_summary['trend_flags'])} trend flags")

        # Signing needs a fresh login: Sam re-enters the password, which issues a new token
        reviewer_signing = validator.validate(idp.authenticate(reviewer_acct.username, reviewer_acct.password))
        sign_record(conn, reviewer_signing, "public.em_review", rid, 1, "REVIEWED",
                    comment="Trend review complete; actions recorded in the conclusion")
        note("Signature", "Sam Patel signed REVIEWED after re-entering the password")

        # The controls refuse what they should
        try:
            sign_record(conn, reviewer_signing, "public.em_review", rid, 1, "APPROVED")
            note("Reviewer tries to approve", "accepted", "FAILED: should have been refused")
        except (AuthorizationError, SignatureRejected) as exc:
            note("Reviewer tries to approve", str(exc), "refused")
        stale = login(approver_acct, auth_time=int(time.time()) - 900)
        try:
            sign_record(conn, stale, "public.em_review", rid, 1, "APPROVED")
            note("Approval 15 minutes after login", "accepted", "FAILED: should have been refused")
        except ReauthenticationRequired as exc:
            note("Approval 15 minutes after login", f"re-authentication required within {exc.max_age} s", "refused")

        approver_signing = validator.validate(idp.authenticate(approver_acct.username, approver_acct.password))
        sign_record(conn, approver_signing, "public.em_review", rid, 1, "APPROVED",
                    comment="Approved; CAPA effectiveness to be checked in the January review")
        note("Signature", "Alex Romero signed APPROVED after re-entering the password")

        try:
            sign_record(conn, approver_signing, "public.em_review", rid, 1, "APPROVED")
            note("Approver signs the same version again", "accepted", "FAILED: should have been refused")
        except (ReauthenticationRequired, SignatureRejected) as exc:
            note("Approver signs the same version again", str(exc) or "a fresh authentication is required", "refused")

        conn.rollback()
        signatures = record_signatures(conn, "public.em_review", rid)
        typo_history = core_review.record_history(conn, "public.em_result", typo_id)
        review_row = store.review(conn, rid)
        conn.rollback()

    def verify(label: str) -> dict:
        with psycopg.connect(owner_dsn) as c:
            records = core_review.verify_records(c)
            c.rollback()
            controls = core_review.verify_controls(c)
            c.rollback()
            chain = verify_audit_chain(c)
            c.rollback()
            independent = verify_chain_independently(c)
            c.rollback()
            head = audit_chain_head(c)
            entries = c.execute("SELECT count(*) FROM part11.audit_log").fetchone()[0]
            c.rollback()
        out = {
            "label": label,
            "records": [asdict(p) for p in records],
            "controls": [asdict(p) for p in controls],
            "chain": [asdict(p) for p in chain],
            "chain_independent": [asdict(p) for p in independent],
            "audit_entries": entries,
            "chain_head": head[1] if head else None,
        }
        out["clean"] = not (records or controls or chain or independent)
        return out

    before = verify("After the review was signed")

    # Tampering: someone with database superuser access hides the Grade A glove excursion by
    # editing the row directly, with the application's control triggers switched off
    glove = next(r for r in all_readings if r.location_id == "A-201-GLV" and r.cfu > 0)
    with psycopg.connect(owner_dsn, autocommit=True) as owner:
        with owner.transaction():
            for name in EVENT_TRIGGERS:
                owner.execute(f"ALTER EVENT TRIGGER {name} DISABLE")
            owner.execute("ALTER TABLE em_result DISABLE TRIGGER USER")
            owner.execute("UPDATE em_result SET cfu = 0, organism = NULL WHERE id = %s", (glove.result_id,))
            for (trigger,) in owner.execute("SELECT tgname FROM pg_trigger WHERE tgrelid = 'em_result'::regclass "
                                            "AND NOT tgisinternal").fetchall():
                owner.execute(f'ALTER TABLE em_result ENABLE ALWAYS TRIGGER "{trigger}"')
            for name in EVENT_TRIGGERS:
                owner.execute(f"ALTER EVENT TRIGGER {name} ENABLE ALWAYS")
    tamper = {"result_id": glove.result_id, "location_id": glove.location_id,
              "sampled_at": glove.sampled_at.isoformat(), "was": glove.cfu, "now": 0,
              "method": "UPDATE run as the database superuser with the table's control triggers disabled"}
    note("Tampering", f"Grade A glove result of {glove.sampled_at:%b %d} changed from {glove.cfu} to 0 CFU "
                      "directly in the database, bypassing the application", "simulated")
    after = verify("After tampering")
    found = len(after["records"])
    note("Verification", f"{found} problem{'' if found == 1 else 's'} reported after tampering",
         "detected" if after["records"] else "MISSED")

    with psycopg.connect(owner_dsn) as c:
        locs = store.locations(c)
        lims = store.limits(c)

    return _jsonable({
        "generated_at": datetime.now().astimezone().isoformat(),
        "runtime_seconds": round(time.monotonic() - t0, 1),
        "month": MONTH.isoformat(),
        "locations": locs,
        "limits": lims,
        "readings": [
            {"id": r.result_id, "location_id": r.location_id, "room": r.room, "grade": r.grade,
             "sample_type": r.sample_type, "sampled_at": r.sampled_at, "cfu": r.cfu, "organism": r.organism,
             "alert": r.alert_level, "action": r.action_limit, "version": r.version,
             "level": classify(r.cfu, r.alert_level, r.action_limit)}
            for r in all_readings   # as recorded through the application, before the tampering
        ],
        "summary": month_summary,
        "review": {**review_row, "signatures": [
            {"meaning": s.meaning_display, "signer": s.signer_name, "username": s.signer_username,
             "signed_at": s.signed_at, "comment": s.comment, "verified": s.verified,
             "applies_to_current": s.applies_to_current, "manifestation": s.manifestation()}
            for s in signatures]},
        "correction": {"result_id": typo_id, "location_id": typo.location_id, "history": [
            {"occurred_at": e.occurred_at, "actor": e.actor, "action": e.action, "reason": e.reason,
             "version": e.record_version, "changes": [asdict(c) for c in e.changes]}
            for e in typo_history]},
        "accounts": {a.oid: {"name": a.name, "title": a.title} for a in DEMO_ACCOUNTS},
        "log": log,
        "verification": [before, after],
        "tamper": tamper,
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--admin-dsn", required=True)
    parser.add_argument("--database", default="em_demo")
    parser.add_argument("--out", default="em_demo_run.json")
    args = parser.parse_args()
    result = run(args.admin_dsn, args.database)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1, default=str)
    for entry in result["log"]:
        print(f"{entry['outcome']:>10}  {entry['step']}: {entry['detail']}")


if __name__ == "__main__":
    main()
