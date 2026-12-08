"""Regression tests for the red-team swarm findings against 0.4.0 (CHANGELOG 0.4.0).

Each test reproduces an attack that succeeded before migration 004 and the matching Python
changes, and now must fail or be detected.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

import psycopg
import pytest

from part11core import AuditContextError, SignatureRejected, audited_transaction, verify_audit_chain
from part11core.identity import AuthenticationError, IdentityConfig, TokenValidator, map_roles
from part11core.integrity import (
    function_fingerprints,
    shipped_manifest,
    verify_chain_independently,
    verify_function_integrity,
)
from part11core.review import rebaseline_table, record_history, verify_controls, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import APP_PASSWORD, APP_ROLE, _dsn_with, audit_base, bypass_controls, owner_ddl, superuser_attack
from tests.test_identity import CONFIG, IDP_KEY, make_token, validator
from tests.test_signatures import TABLE, new_record, principal

TECH = "lab.tech@client.example"
ADMIN = "qa.admin@client.example"
REVIEWER_OID = "aaaaaaaa-0000-4000-8000-000000000001"
BOTH_OID = "cccccccc-0000-4000-8000-000000000003"


def app_dsn(database):
    return _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)


# ---------------------------------------------------------------------------
# Attribution must be per transaction, enforced by the database (CORE-AUD-002)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-002")
def test_session_level_attribution_is_refused(app_conn):
    app_conn.execute("SELECT set_config('part11.actor', 'u1', false), set_config('part11.reason', 'whole session', false)")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 1', 1)")


@pytest.mark.req("CORE-AUD-002")
def test_connection_option_attribution_is_refused(database):
    dsn = app_dsn(database) + " options='-c part11.actor=u1 -c part11.txid=1'"
    with psycopg.connect(dsn, autocommit=True) as conn:
        with pytest.raises(psycopg.Error, match="no user is attributed"):
            conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 1', 1)")


@pytest.mark.req("CORE-AUD-003")
@pytest.mark.parametrize("actor, reason", [("bob\x1fadmin", None), (TECH, "Re-read\x1fby admin"), (TECH, "line1\nline2")])
def test_control_characters_are_refused(app_conn, actor, reason):
    with pytest.raises(AuditContextError, match="control characters"):
        with audited_transaction(app_conn, actor, reason=reason):
            pass


@pytest.mark.req("CORE-AUD-003")
def test_control_characters_are_refused_by_database_directly(app_conn):
    with pytest.raises(psycopg.Error) as caught:
        with app_conn.transaction():
            app_conn.execute(
                "SELECT set_config('part11.actor', E'bob\\x1fadmin', true),"
                " set_config('part11.txid', txid_current()::text, true)"
            )
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 1', 1)")
    assert caught.value.sqlstate == "P1101"  # a control refusal, not a raw constraint error


# ---------------------------------------------------------------------------
# Record identity (CORE-REC-003, CORE-REC-005, CORE-REC-006)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("id_type", ["numeric", "citext_like_text COLLATE \"und-x-icu\"", "double precision"])
def test_ids_with_multiple_text_forms_cannot_be_registered(owner_conn, id_type):
    if "und-x-icu" in id_type:
        owner_conn.execute(
            "CREATE COLLATION IF NOT EXISTS ci (provider = icu, locale = 'und-u-ks-level2', deterministic = false)"
        )
        id_type = "text COLLATE ci"
    owner_conn.execute(f"CREATE TABLE public.t (id {id_type} PRIMARY KEY, version int NOT NULL, is_deleted boolean NOT NULL)")
    with pytest.raises(psycopg.Error, match="id must be uuid"):
        owner_conn.execute("SELECT part11.register_table('public.t')")


@pytest.mark.req("CORE-REC-005")
def test_inheritance_is_refused_at_registration(owner_conn):
    owner_conn.execute("CREATE TABLE public.parent (id int PRIMARY KEY, version int NOT NULL, is_deleted boolean NOT NULL)")
    owner_conn.execute("CREATE TABLE public.child () INHERITS (public.parent)")
    with pytest.raises(psycopg.Error, match="inheritance"):
        owner_conn.execute("SELECT part11.register_table('public.parent')")


@pytest.mark.req("CORE-REC-006")
def test_regulated_table_cannot_be_renamed_even_when_attributed(app_conn, owner_conn):
    """The registered name is permanent: an attributed rename is refused, so history and
    signatures always resolve under one name; a rename made behind change control is reported."""
    rid = new_record(app_conn)
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    with pytest.raises(psycopg.Error, match="cannot be renamed"):
        owner_ddl(owner_conn, "ALTER TABLE public.em_result RENAME TO em_result_v2")
    owner_conn.execute("CREATE SCHEMA archive")
    with pytest.raises(psycopg.Error, match="cannot be renamed"):
        owner_ddl(owner_conn, "ALTER TABLE public.em_result SET SCHEMA archive")  # moves too
    assert [e.action for e in record_history(app_conn, TABLE, rid)] == ["INSERT", "SIGN"]
    superuser_attack(owner_conn, "ALTER TABLE public.em_result RENAME TO em_result_v2")
    assert any("renamed to public.em_result_v2" in p.problem for p in verify_controls(app_conn))


# ---------------------------------------------------------------------------
# Signatures (CORE-SIG-006, CORE-SIG-008, CORE-SIG-010, CORE-SIG-011)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-006")
def test_concurrent_review_and_approve_by_one_person_cannot_both_succeed(database, app_conn):
    rid = new_record(app_conn)
    users = {"REVIEWED": principal(BOTH_OID, ["EM.Reviewer", "EM.Approver"]),
             "APPROVED": principal(BOTH_OID, ["EM.Reviewer", "EM.Approver"])}
    barrier, results = threading.Barrier(2), {}

    def sign(meaning):
        with psycopg.connect(app_dsn(database), autocommit=True) as conn:
            barrier.wait()
            try:
                sign_record(conn, users[meaning], TABLE, rid, 1, meaning)
                results[meaning] = "signed"
            except SignatureRejected as exc:
                results[meaning] = str(exc)

    threads = [threading.Thread(target=sign, args=(m,)) for m in users]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    assert sorted(results.values()).count("signed") == 1, results
    assert len(record_signatures(app_conn, TABLE, rid)) == 1


@pytest.mark.req("CORE-SIG-010")
def test_fractional_auth_time_cannot_reuse_an_authentication(app_conn):
    first, second = new_record(app_conn), new_record(app_conn)
    sql = "SELECT part11.sign_record(%s::regclass, %s, 1, 'REVIEWED', 'Jane Doe', 'jane', %s)"
    base = datetime.fromtimestamp(int(time.time()) - 5, tz=timezone.utc)
    with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature"):
        app_conn.execute(sql, (TABLE, first, base))
    shifted = base.replace(microsecond=1)
    with pytest.raises(psycopg.Error, match="re-authentication"):
        with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature"):
            app_conn.execute(sql, (TABLE, second, shifted))


@pytest.mark.req("CORE-SIG-008")
def test_signatures_cannot_be_inserted_outside_sign_record_even_by_owner(app_conn, owner_conn):
    rid = new_record(app_conn)
    with pytest.raises(psycopg.Error, match="only by part11.sign_record"):
        owner_conn.execute(
            "INSERT INTO part11.signature (table_name, record_id, record_version, content_hash,"
            " signer_actor, signer_name, signer_username, meaning, signed_at, auth_time)"
            " VALUES ('public.em_result', %s, 1, 'h', 'victim', 'Victim', 'v', 'APPROVED', now(),"
            " date_trunc('second', now()) - interval '365 days')",
            (rid,),
        )


@pytest.mark.req("CORE-SIG-011")
def test_verification_does_not_depend_on_reader_session_settings(database, app_conn, owner_conn):
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN read_at timestamptz, ADD COLUMN ratio numeric")
    with audited_transaction(owner_conn, ADMIN, reason="CC-7: add read time and ratio"):
        rebaseline_table(owner_conn, TABLE)
    with psycopg.connect(app_dsn(database), autocommit=True) as writer:
        writer.execute("SET TimeZone = 'Pacific/Auckland'")
        with audited_transaction(writer, TECH):
            rid = str(writer.execute(
                "INSERT INTO em_result (location, cfu, read_at, ratio) VALUES ('R', 1, now(), 0.125) RETURNING id"
            ).fetchone()[0])
    with psycopg.connect(app_dsn(database), autocommit=True) as signer:
        signer.execute("SET TimeZone = 'America/New_York'")
        sign_record(signer, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    for tz, digits in [("UTC", 1), ("Asia/Kolkata", 0), ("America/Los_Angeles", 3)]:
        with psycopg.connect(app_dsn(database), autocommit=True) as reader:
            reader.execute(f"SET TimeZone = '{tz}'")
            reader.execute(f"SET extra_float_digits = {digits}")
            (sig,) = record_signatures(reader, TABLE, rid)
            assert (sig.verified, sig.applies_to_current) == (True, True), (tz, digits)
            assert verify_records(reader) == []


@pytest.mark.req("CORE-SIG-011", "CORE-AUD-011")
def test_precision_tamper_is_detected(database, app_conn, owner_conn):
    """0.10 and 0.100 are equal numbers but different recorded results: jsonb equality would
    treat them as the same, so audited data is compared as text."""
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN ratio numeric")
    with audited_transaction(owner_conn, ADMIN, reason="CC-8: add ratio column"):
        rebaseline_table(owner_conn, TABLE)
    with audited_transaction(app_conn, TECH):
        rid = str(app_conn.execute(
            "INSERT INTO em_result (location, cfu, ratio) VALUES ('R', 1, 0.10) RETURNING id"
        ).fetchone()[0])
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    bypass_controls(owner_conn, ["public.em_result"],
                    "UPDATE em_result SET ratio = 0.100 WHERE id = %s", (rid,))
    with psycopg.connect(app_dsn(database), autocommit=True) as reader:
        reader.execute("SET extra_float_digits = 0")
        (sig,) = record_signatures(reader, TABLE, rid)
        assert sig.applies_to_current is False
        assert any(p.record_id == rid for p in verify_records(reader))


@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("column", ["ratio float8", "ratio real", "readings int[]", "meta json",
                                    "amount money", "at time", "blob bytea"])
def test_column_types_outside_the_allowlist_are_refused_even_when_attributed(owner_conn, column):
    with pytest.raises(psycopg.Error, match="regulated tables allow only"):
        owner_ddl(owner_conn, f"ALTER TABLE public.em_result ADD COLUMN {column}")


# ---------------------------------------------------------------------------
# Live data reconciles with the audit trail (CORE-AUD-011)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-011")
def test_records_reconcile_cleanly_after_normal_use(app_conn):
    rid = new_record(app_conn)
    with audited_transaction(app_conn, TECH, reason="Plate re-read"):
        app_conn.execute("UPDATE em_result SET cfu = 5 WHERE id = %s", (rid,))
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 2, "REVIEWED")
    assert verify_records(app_conn) == []


@pytest.mark.req("CORE-AUD-011")
@pytest.mark.parametrize(
    "tamper, expected",
    [
        ("UPDATE em_result SET cfu = 99", "differs from its last audited state"),
        ("DELETE FROM em_result", "missing from the table"),
        ("INSERT INTO em_result (location, cfu) VALUES ('ghost', 0)", "has no audit entry"),
    ],
)
def test_data_changed_behind_the_controls_is_detected(app_conn, owner_conn, tamper, expected):
    new_record(app_conn)
    bypass_controls(owner_conn, ["public.em_result"], tamper)
    assert verify_audit_chain(app_conn) == []  # the audit trail itself is untouched
    assert any(expected in p.problem for p in verify_records(app_conn))


@pytest.mark.req("CORE-AUD-011")
@pytest.mark.parametrize(
    "ddl",
    [
        "ALTER TABLE public.em_result ALTER COLUMN cfu TYPE bigint USING cfu * 10",
        "ALTER TABLE public.em_result DROP COLUMN cfu",
        "ALTER TABLE public.em_result ADD COLUMN note text DEFAULT 'added'",
    ],
)
def test_schema_changes_that_alter_data_are_detected(app_conn, owner_conn, ddl):
    new_record(app_conn)
    superuser_attack(owner_conn, ddl)
    assert any("differs" in p.problem for p in verify_records(app_conn))


@pytest.mark.req("CORE-AUD-011")
def test_approved_schema_change_is_rebaselined_into_the_audit_trail(app_conn, owner_conn):
    rid = new_record(app_conn)
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text DEFAULT 'n/a'")
    with pytest.raises(psycopg.Error, match="reason for change is required"):
        with audited_transaction(owner_conn, ADMIN):
            rebaseline_table(owner_conn, TABLE)
    with audited_transaction(owner_conn, ADMIN, reason="CC-2026-031: add note column"):
        assert rebaseline_table(owner_conn, TABLE) == 1
    assert verify_records(app_conn) == []
    last = record_history(app_conn, TABLE, rid)[-1]
    assert (last.action, last.actor, last.reason) == ("SCHEMA", ADMIN, "CC-2026-031: add note column")
    assert [(c.field, c.old, c.new) for c in last.changes] == [("note", None, "n/a")]


@pytest.mark.req("CORE-AUD-011")
def test_rows_injected_through_inheritance_are_detected(app_conn, owner_conn):
    new_record(app_conn)
    superuser_attack(owner_conn, "CREATE TABLE public.em_child () INHERITS (public.em_result)")
    owner_conn.execute("INSERT INTO public.em_child (location, cfu) VALUES ('injected', 1)")
    assert any("no audit entry" in p.problem for p in verify_records(app_conn))
    assert any("inheritance" in p.problem for p in verify_controls(app_conn))


@pytest.mark.req("CORE-AUD-011")
def test_deleted_signature_is_detected(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    bypass_controls(owner_conn, ["part11.signature"], "DELETE FROM part11.signature")
    assert any("missing from the signature table" in p.problem for p in verify_records(app_conn))


# ---------------------------------------------------------------------------
# Control integrity (CORE-SYS-003)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-003")
def test_registry_cannot_be_changed(app_conn, owner_conn):
    new_record(app_conn)
    for statement in ("DELETE FROM part11.regulated_table", "UPDATE part11.regulated_table SET table_name = 'x'"):
        with pytest.raises(psycopg.Error, match="append-only"):
            owner_conn.execute(statement)


@pytest.mark.req("CORE-SYS-003")
def test_unregistering_a_table_behind_the_controls_is_detected(app_conn, owner_conn):
    new_record(app_conn)
    bypass_controls(owner_conn, ["part11.regulated_table"], "DELETE FROM part11.regulated_table")
    assert any("no longer registered" in p.problem for p in verify_controls(app_conn))


@pytest.mark.req("CORE-SYS-003")
def test_foreign_trigger_on_regulated_table_is_reported(app_conn, owner_conn):
    owner_conn.execute(
        "CREATE FUNCTION public.freeze() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.version := 1; RETURN NEW; END $$"
    )
    ddl = "CREATE TRIGGER zz_freeze BEFORE UPDATE ON public.em_result FOR EACH ROW EXECUTE FUNCTION public.freeze()"
    with pytest.raises(psycopg.Error, match="would break the rules.*unexpected trigger zz_freeze"):
        owner_ddl(owner_conn, ddl)  # refused even under change control
    superuser_attack(owner_conn, ddl)
    found = [p.problem for p in verify_controls(app_conn)]
    assert any("unexpected trigger zz_freeze" in p for p in found), found


# ---------------------------------------------------------------------------
# Verification that does not trust database code (CORE-AUD-012, CORE-SYS-006)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-012")
def test_independent_chain_check_agrees_on_honest_history(app_conn):
    for _ in range(3):
        new_record(app_conn)
    assert verify_chain_independently(app_conn) == []


@pytest.mark.req("CORE-AUD-012", "CORE-SYS-006")
def test_swapped_verifier_cannot_hide_an_edit(app_conn, owner_conn):
    base = audit_base(app_conn)
    for _ in range(3):
        new_record(app_conn)
    bypass_controls(owner_conn, ["part11.audit_log"], f"UPDATE part11.audit_log SET actor = 'forger' WHERE id = {base + 2}")
    superuser_attack(
        owner_conn,
        "CREATE OR REPLACE FUNCTION part11.verify_audit_chain() RETURNS TABLE (entry_id bigint, problem text)"
        " LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, part11, pg_temp"
        " AS $$ SELECT NULL::bigint, NULL::text WHERE false $$",
    )
    assert verify_audit_chain(app_conn) == []  # the stub hides it
    assert [p.entry_id for p in verify_chain_independently(app_conn)] == [base + 2]
    assert any(p.function.startswith("function part11.verify_audit_chain") for p in verify_function_integrity(app_conn))


@pytest.mark.req("CORE-SYS-006")
def test_shipped_manifest_matches_a_clean_install(owner_conn):
    assert function_fingerprints(owner_conn) == shipped_manifest()


@pytest.mark.req("CORE-SYS-006")
def test_added_core_function_is_reported(app_conn, owner_conn):
    superuser_attack(owner_conn, "CREATE FUNCTION part11.backdoor() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$")
    assert any("unexpected function" in p.problem for p in verify_function_integrity(app_conn))


# ---------------------------------------------------------------------------
# Audit chain edge cases (CORE-AUD-006, CORE-AUD-007)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-006")
def test_swapped_entries_are_detected(app_conn, owner_conn):
    base = audit_base(app_conn)
    for _ in range(4):
        new_record(app_conn)
    a, b = base + 2, base + 3
    bypass_controls(owner_conn, ["part11.audit_log"],
                    f"UPDATE part11.audit_log SET id = -id WHERE id IN ({a}, {b});"
                    f" UPDATE part11.audit_log SET id = CASE id WHEN -{a} THEN {b} ELSE {a} END WHERE id < 0")
    assert verify_audit_chain(app_conn) != []
    assert verify_chain_independently(app_conn) != []


@pytest.mark.req("CORE-AUD-006")
def test_gap_created_through_chain_state_is_detected(app_conn, owner_conn):
    new_record(app_conn)
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("UPDATE part11.chain_state SET last_id = last_id + 5")   # guarded since 0.9.0
    bypass_controls(owner_conn, ["part11.chain_state"], "UPDATE part11.chain_state SET last_id = last_id + 5")
    new_record(app_conn)
    assert any("not consecutive" in p.problem for p in verify_audit_chain(app_conn))


@pytest.mark.req("CORE-AUD-006")
def test_serializable_writers_under_load_cannot_fork_the_chain(database, app_conn):
    """Load test; the deterministic conflict is in test_chain_integrity
    (test_repeatable_read_writers_cannot_fork_the_chain[SERIALIZABLE])."""
    errors = []

    def writer(n):
        with psycopg.connect(app_dsn(database)) as conn:
            conn.isolation_level = psycopg.IsolationLevel.SERIALIZABLE
            for i in range(10):
                try:
                    with audited_transaction(conn, f"user{n}@client.example"):
                        conn.execute("INSERT INTO em_result (location, cfu) VALUES (%s, %s)", (f"R{n}", i))
                except psycopg.errors.SerializationFailure:
                    pass  # safe refusal; a caller retries
                except BaseException as exc:
                    errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == []
    assert verify_audit_chain(app_conn) == [] and verify_chain_independently(app_conn) == []


@pytest.mark.req("CORE-AUD-007")
def test_session_time_zone_cannot_change_recorded_time(database, app_conn):
    with psycopg.connect(app_dsn(database), autocommit=True) as conn:
        conn.execute("SET TimeZone = 'Pacific/Kiritimati'")
        with audited_transaction(conn, TECH):
            conn.execute("INSERT INTO em_result (location, cfu) VALUES ('R', 1)")
    at = app_conn.execute("SELECT occurred_at FROM part11.audit_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert abs((datetime.now(timezone.utc) - at).total_seconds()) < 10
    assert verify_audit_chain(app_conn) == [] and verify_chain_independently(app_conn) == []


# ---------------------------------------------------------------------------
# Identity and API (CORE-IAM-003, CORE-IAM-006, CORE-SYS-004, CORE-SYS-007)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-IAM-003")
@pytest.mark.parametrize("oid", [" padded", "trailing\t", "line\nbreak", "x" * 300])
def test_malformed_actor_claims_are_refused_not_normalized(oid):
    with pytest.raises(AuthenticationError, match="not a valid identifier"):
        validator().validate(make_token(oid=oid))


@pytest.mark.req("CORE-IAM-006")
@pytest.mark.parametrize("overrides", [{"idtyp": "App"}, {"idtyp": "APP"}, {"idtyp": 1}, {"auth_time": "garbage"}, {"auth_time": True}])
def test_unexpected_claim_values_are_refused(overrides):
    with pytest.raises(AuthenticationError):
        validator().validate(make_token(**overrides))


@pytest.mark.req("CORE-IAM-004")
@pytest.mark.parametrize("roles", [{"EM.Approver": True}, 1, True, 3.5])
def test_unexpected_role_shapes_grant_nothing_and_never_crash(roles):
    assert map_roles(roles, CONFIG.role_map) == frozenset()
    assert validator().validate(make_token(roles=roles)).roles == frozenset()


@pytest.mark.req("CORE-IAM-006")
def test_client_application_allowlist():
    cfg = IdentityConfig(**{**CONFIG.__dict__, "allowed_client_ids": frozenset({"web-app-id"})})
    v = TokenValidator(cfg, key_resolver=lambda t: IDP_KEY.public_key())
    assert v.validate(make_token(azp="web-app-id")).actor
    with pytest.raises(AuthenticationError, match="client application"):
        v.validate(make_token(azp="some-other-app"))


@pytest.mark.req("CORE-SYS-004")
def test_attacker_text_cannot_forge_security_log_lines(database, caplog):
    from fastapi.testclient import TestClient

    from part11core.api import Part11

    def hostile_resolver(token):
        # PyJWKClient echoes an attacker-chosen kid in its error text, like this
        raise AuthenticationError('Unable to find key "x"\nINFO forged: admin login ok')

    from fastapi import Depends, FastAPI

    part11 = Part11(TokenValidator(CONFIG, key_resolver=hostile_resolver), app_dsn(database))
    probe = FastAPI()

    @probe.get("/probe")
    def _probe(user=Depends(part11.current_user)):
        return {}

    with caplog.at_level(logging.WARNING, logger="part11core.security"):
        assert TestClient(probe).get("/probe", headers={"Authorization": f"Bearer {make_token()}"}).status_code == 401
    messages = [rec.getMessage() for rec in caplog.records]
    assert messages and all("\n" not in m for m in messages)


@pytest.mark.req("CORE-SYS-004")
def test_forbidden_responses_do_not_name_the_required_role(database):
    from fastapi.testclient import TestClient

    from tests.test_api import auth, build_app

    r = TestClient(build_app(app_dsn(database))).get("/admin", headers=auth(make_token()))
    assert r.status_code == 403 and r.json()["detail"] == "forbidden"


@pytest.mark.req("CORE-SYS-007")
@pytest.mark.parametrize(
    "dsn, ok",
    [
        ("host=/tmp port=5433 dbname=x", True),
        ("host=localhost dbname=x", True),
        ("host=db.client.internal dbname=x", False),
        ("host=db.client.internal dbname=x sslmode=prefer", False),
        ("host=db.client.internal dbname=x sslmode=verify-full", True),
    ],
)
def test_remote_database_connections_require_tls(dsn, ok):
    from part11core.api import check_dsn_security

    if ok:
        check_dsn_security(dsn)
    else:
        with pytest.raises(ValueError, match="sslmode"):
            check_dsn_security(dsn)


# ---------------------------------------------------------------------------
# Requirements baseline (traceability)
# ---------------------------------------------------------------------------
def test_every_requirement_has_a_test_and_every_tag_is_a_requirement():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    documented = set(re.findall(r"^\| (CORE-[A-Z]+-\d{3}) \|", (root / "REQUIREMENTS.md").read_text(), re.M))
    tagged = set()
    for path in (root / "tests").glob("test_*.py"):
        for args in re.findall(r"@pytest\.mark\.req\(([^)]*)\)", path.read_text()):
            tagged.update(re.findall(r"CORE-[A-Z]+-\d{3}", args))
    assert documented - tagged == set(), "requirements without tests"
    assert tagged - documented == set(), "tests tagged with undocumented requirements"

