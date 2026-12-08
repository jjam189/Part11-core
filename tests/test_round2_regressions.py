"""Regression tests for red-team round 2 against 0.5.0 (CHANGELOG 0.6.0, migration 006)."""

from __future__ import annotations

import threading
import time

import psycopg
import pytest

from part11core import AuditContextError, SignatureRejected, audited_transaction
from part11core.__main__ import main as cli
from part11core.api import check_dsn_security
from part11core.identity import AuthenticationError, IdentityConfig, TokenValidator
from part11core.integrity import verify_chain_independently, verify_function_integrity
from part11core.review import rebaseline_table, verify_controls, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import APP_PASSWORD, APP_ROLE, DBA, _dsn_with, bypass_controls, owner_ddl, superuser_attack
from tests.test_identity import CONFIG, IDP_KEY, make_token, validator
from tests.test_signatures import TABLE, new_record, principal

TECH = "lab.tech@client.example"
REVIEWER_OID = "aaaaaaaa-0000-4000-8000-000000000001"


def app_dsn(database):
    return _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)


def problems(conn):
    return [p.problem for p in verify_controls(conn)]


# ---------------------------------------------------------------------------
# STRICT functions, event trigger definitions, full fingerprints (CORE-SYS-003, CORE-SYS-006)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-006", "CORE-SYS-008")
def test_strict_write_audit_cannot_silently_disable_auditing(app_conn, owner_conn):
    owner_ddl(owner_conn, "ALTER FUNCTION part11.write_audit(text, text, text, integer, jsonb, jsonb) STRICT")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('no actor', 1)")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("ALTER TABLE public.em_result ADD COLUMN x int")
    assert any("marked STRICT" in p for p in problems(app_conn))
    assert any("write_audit" in p.function for p in verify_function_integrity(app_conn))


@pytest.mark.req("CORE-SYS-008")
def test_filtered_or_repointed_event_trigger_is_reported(app_conn, owner_conn):
    owner_conn.execute("DROP EVENT TRIGGER part11_ddl_change_control")
    owner_conn.execute(
        "CREATE EVENT TRIGGER part11_ddl_change_control ON ddl_command_end WHEN TAG IN ('COMMENT')"
        " EXECUTE FUNCTION part11.ddl_change_control()"
    )
    owner_conn.execute("ALTER EVENT TRIGGER part11_ddl_change_control ENABLE ALWAYS")
    assert any("differs from the shipped definition" in p for p in problems(app_conn))
    assert any(p.function.startswith("event trigger") for p in verify_function_integrity(app_conn))


@pytest.mark.req("CORE-SYS-003")
def test_core_trigger_pointed_at_a_noop_is_reported(app_conn, owner_conn):
    superuser_attack(
        owner_conn,
        "CREATE FUNCTION part11.noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;"
        " DROP TRIGGER signature_no_update_delete ON part11.signature;"
        " CREATE TRIGGER signature_no_update_delete BEFORE UPDATE OR DELETE ON part11.signature"
        " FOR EACH ROW EXECUTE FUNCTION part11.noop();"
        " ALTER TABLE part11.signature ENABLE ALWAYS TRIGGER signature_no_update_delete",
    )
    found = problems(app_conn)
    assert any("calls unexpected function" in p for p in found)
    assert any("signature_no_update_delete" in p.function for p in verify_function_integrity(app_conn))


# ---------------------------------------------------------------------------
# Structural fingerprint of regulated tables (CORE-SYS-010)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-010")
def test_structure_verifies_clean_after_attributed_changes(app_conn, owner_conn):
    owner_ddl(owner_conn, "CREATE INDEX em_loc_idx ON public.em_result (location)")
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text")
    with audited_transaction(owner_conn, DBA, reason="CC-9: rebaseline after adding note"):
        rebaseline_table(owner_conn, TABLE)
    assert verify_controls(app_conn) == []


@pytest.mark.req("CORE-SYS-010")
@pytest.mark.parametrize(
    "setup, change",
    [
        ("CREATE UNIQUE INDEX em_loc_uq ON public.em_result (location)", "DROP INDEX public.em_loc_uq"),
        (None, "ALTER TABLE public.em_result DROP CONSTRAINT em_result_cfu_check"),
        (None, "ALTER TABLE public.em_result ALTER COLUMN location DROP NOT NULL"),
        (None, "ALTER TABLE public.em_result ENABLE ROW LEVEL SECURITY"),
        (None, "ALTER TABLE public.em_result ALTER COLUMN cfu SET DEFAULT 0"),
    ],
)
def test_structural_change_outside_change_control_is_reported(app_conn, owner_conn, setup, change):
    if setup:
        owner_ddl(owner_conn, setup)
    superuser_attack(owner_conn, change)
    assert any("table structure differs" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-008")
def test_unattributed_index_drop_is_rolled_back(app_conn, owner_conn):
    owner_ddl(owner_conn, "CREATE UNIQUE INDEX em_loc_uq ON public.em_result (location)")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("DROP INDEX public.em_loc_uq")
    owner_ddl(owner_conn, "DROP INDEX public.em_loc_uq", reason="CC-11: remove unused index")
    assert verify_controls(app_conn) == []


@pytest.mark.req("CORE-SYS-010")
def test_dependency_on_a_custom_helper_is_refused_and_reported(app_conn, owner_conn):
    """A helper's own helpers are invisible to PostgreSQL's dependency tracking, so regulated
    tables may depend only on built-in and core functions."""
    owner_conn.execute("CREATE FUNCTION public.cfu_limit() RETURNS int LANGUAGE sql IMMUTABLE AS $$ SELECT 100 $$")
    owner_conn.execute(
        "CREATE FUNCTION public.cfu_in_spec(v int) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT v <= public.cfu_limit() $$"
    )
    with pytest.raises(psycopg.Error, match="would break the rules.*public.cfu_in_spec"):
        owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD CONSTRAINT cfu_spec CHECK (public.cfu_in_spec(cfu))")
    superuser_attack(owner_conn, "ALTER TABLE public.em_result ADD CONSTRAINT cfu_spec CHECK (public.cfu_in_spec(cfu))")
    found = problems(app_conn)
    assert any("public.cfu_in_spec(integer)" in p and "not built in" in p for p in found)
    assert any("table structure differs" in p for p in found)


@pytest.mark.req("CORE-SYS-008")
def test_drops_on_quoted_table_names_are_controlled(app_conn, owner_conn):
    owner_conn.execute(
        'CREATE TABLE public."EmResult" (id uuid PRIMARY KEY DEFAULT gen_random_uuid(),'
        ' version integer NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)'
    )
    owner_ddl(owner_conn, "SELECT part11.register_table('public.\"EmResult\"')", reason="CC-12: register EmResult")
    with pytest.raises(psycopg.Error, match="no user is attributed|cannot be dropped"):
        owner_conn.execute('DROP TRIGGER part11_no_delete ON public."EmResult"')
    with pytest.raises(psycopg.Error, match="cannot be dropped"):
        owner_ddl(owner_conn, 'DROP TABLE public."EmResult"', reason="CC-13: drop EmResult")


@pytest.mark.req("CORE-SYS-003")
def test_row_level_security_on_core_tables_is_reported(app_conn, owner_conn):
    superuser_attack(owner_conn, "ALTER TABLE part11.audit_log ENABLE ROW LEVEL SECURITY")
    assert any("row level security" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-001")
def test_migration_ledger_is_append_only(owner_conn):
    with pytest.raises(psycopg.Error, match="append-only"):
        owner_conn.execute("DELETE FROM part11.schema_migration")


# ---------------------------------------------------------------------------
# Rebaseline cannot launder tampering (CORE-AUD-011)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-011")
@pytest.mark.parametrize(
    "tamper, message",
    [
        ("UPDATE em_result SET cfu = 77", "changed in existing columns"),
        ("INSERT INTO em_result (location, cfu) VALUES ('ghost', 0)", "has no audit entry"),
    ],
)
def test_rebaseline_refuses_to_launder_tampered_data(app_conn, owner_conn, tamper, message):
    new_record(app_conn)
    bypass_controls(owner_conn, ["public.em_result"], tamper)
    with pytest.raises(psycopg.Error, match=message):
        with audited_transaction(owner_conn, DBA, reason="CC-10: attempted laundering"):
            rebaseline_table(owner_conn, TABLE)
    assert verify_records(app_conn) != []


# ---------------------------------------------------------------------------
# Signing time, inputs and errors (CORE-SIG-001, CORE-SIG-005, CORE-SIG-012)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-005")
def test_signature_taken_behind_a_slow_writer_still_verifies(database, app_conn):
    rid = new_record(app_conn)
    blocker = psycopg.connect(app_dsn(database))
    try:
        with audited_transaction(blocker, TECH):  # holds the chain lock
            blocker.execute("INSERT INTO em_result (location, cfu) VALUES ('slow', 1)")
            result = {}

            def sign():
                with psycopg.connect(app_dsn(database), autocommit=True) as conn:
                    result["id"] = sign_record(conn, principal(REVIEWER_OID, ["EM.Reviewer"], auth_age=1), TABLE, rid, 1, "REVIEWED")

            t = threading.Thread(target=sign)
            t.start()
            time.sleep(2.5)  # the signer waits behind the open audited transaction
        t.join(10)
    finally:
        blocker.close()
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert sig.verified is True and sig.applies_to_current is True
    at = app_conn.execute("SELECT occurred_at FROM part11.audit_log WHERE action = 'SIGN'").fetchone()[0]
    assert abs((at - sig.signed_at).total_seconds()) < 1


@pytest.mark.req("CORE-SIG-012")
@pytest.mark.parametrize("comment, name, message", [("x" * 2001, "Jane Doe", "comment exceeds"),
                                                     (None, "Jane\x85Doe", "control characters")])
def test_invalid_signature_inputs_are_rejected_cleanly(app_conn, comment, name, message):
    rid = new_record(app_conn)
    user = principal(REVIEWER_OID, ["EM.Reviewer"], name=name)
    with pytest.raises(SignatureRejected, match=message):
        sign_record(app_conn, user, TABLE, rid, 1, "REVIEWED", comment=comment)


# ---------------------------------------------------------------------------
# Silent rollbacks and the independent verifier under load (CORE-AUD-002, CORE-AUD-012)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-002")
def test_caught_error_inside_audited_transaction_is_not_reported_as_success(app_conn):
    with pytest.raises(AuditContextError, match="rolled back"):
        with audited_transaction(app_conn, TECH):
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('kept?', 1)")
            try:
                app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('bad', -1)")
            except psycopg.errors.CheckViolation:
                pass  # swallowed by careless application code
    assert app_conn.execute("SELECT count(*) FROM em_result").fetchone()[0] == 0


@pytest.mark.req("CORE-AUD-012")
def test_independent_verifier_has_no_false_alarms_under_write_load(database, app_conn):
    stop, errors, writes = threading.Event(), [], []

    def writer():
        try:
            with psycopg.connect(app_dsn(database), autocommit=True) as conn:
                while not stop.is_set():
                    with audited_transaction(conn, TECH):
                        conn.execute("INSERT INTO em_result (location, cfu) VALUES ('load', 1)")
                    writes.append(1)
        except BaseException as exc:  # surfaced below, never swallowed
            errors.append(exc)

    threads = [threading.Thread(target=writer) for _ in range(3)]
    for t in threads:
        t.start()
    checks, deadline = 0, time.monotonic() + 20
    try:
        # Keep verifying until the writers have committed plenty of entries during the checks
        while (checks < 15 or len(writes) < 100) and time.monotonic() < deadline and not errors:
            assert verify_chain_independently(app_conn) == []
            checks += 1
    finally:
        stop.set()
        for t in threads:
            t.join(10)
    assert errors == []
    assert checks >= 15 and len(writes) >= 100  # the check really ran under load


# ---------------------------------------------------------------------------
# TLS, CLI and identity (CORE-SYS-007, CORE-SYS-009, CORE-IAM-002, CORE-IAM-006)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-007")
@pytest.mark.parametrize("dsn, env", [
    ("hostaddr=203.0.113.5 dbname=x", {}),
    ("host=localhost hostaddr=203.0.113.5 dbname=x", {}),
    ("dbname=x", {"PGHOST": "db.client.internal"}),
    ("host=db.client.internal dbname=x", {"PGSSLMODE": "disable"}),
    ("service=prod", {}),
])
def test_tls_requirement_cannot_be_bypassed(monkeypatch, dsn, env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ValueError):
        check_dsn_security(dsn)


@pytest.mark.req("CORE-SYS-009")
@pytest.mark.parametrize("content", [None, "", "\n\n"])
def test_missing_or_emptied_anchor_store_is_an_error(database, app_conn, capsys, tmp_path, content):
    new_record(app_conn)
    path = tmp_path / "anchors.jsonl"
    if content is not None:
        path.write_text(content)
    assert cli(["verify", "--dsn", app_dsn(database), "--anchors", str(path)]) == 2
    capsys.readouterr()


@pytest.mark.req("CORE-SYS-009")
def test_connection_failure_exits_2_not_1(capsys):
    assert cli(["verify", "--dsn", "host=/tmp port=5433 dbname=does_not_exist user=nobody"]) == 2
    assert "cannot connect" in capsys.readouterr().out


@pytest.mark.req("CORE-IAM-002")
@pytest.mark.parametrize("auth_time", ["1700000000", " 1700000000", 1700000000.5, True, 0, -5])
def test_auth_time_must_be_a_positive_integer(auth_time):
    with pytest.raises(AuthenticationError, match="auth_time"):
        validator().validate(make_token(auth_time=auth_time))


@pytest.mark.req("CORE-IAM-006")
def test_okta_client_allowlist_uses_cid():
    cfg = IdentityConfig.for_okta("client.okta.com", "api://part11", role_map={"g": "Viewer"})
    cfg = IdentityConfig(**{**cfg.__dict__, "allowed_client_ids": frozenset({"0oa-web-app"})})
    v = TokenValidator(cfg, key_resolver=lambda t: IDP_KEY.public_key())
    token = make_token(iss=cfg.issuer, aud="api://part11", uid="00u1abcd", tid=None, scp=["openid"], cid="0oa-web-app")
    assert v.validate(token).actor == "00u1abcd"
    assert CONFIG  # Entra preset untouched


def test_committed_schema_snapshot_matches_a_clean_install(owner_conn):
    """Documentation control (11.10(k)): the committed schema snapshot is current."""
    from pathlib import Path

    from part11core.integrity import schema_snapshot

    committed = (Path(__file__).resolve().parents[1] / "docs" / "SCHEMA_SNAPSHOT.sql").read_text()
    assert schema_snapshot(owner_conn) == committed, "run scripts/build_manifest.py and commit the result"
