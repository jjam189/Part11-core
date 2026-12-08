"""Regression tests for the FDA-style audit findings (CHANGELOG 0.4.0).

Each of the six confirmed weaknesses has a test here that failed against 0.3.1.
"""

from __future__ import annotations

import logging
import time

import psycopg
import pytest
from fastapi.testclient import TestClient

from part11core import (
    AuditContextError,
    ReauthenticationRequired,
    SignatureRejected,
    audited_transaction,
    verify_audit_chain,
)
from part11core.anchors import JsonlAnchorStore, create_anchor, verify_anchors
from part11core.identity import AuthenticationError, IdentityConfig, TokenValidator
from part11core.review import record_history, verify_controls
from part11core.signatures import record_signatures, sign_record
from tests.conftest import superuser_attack, APP_PASSWORD, APP_ROLE, _dsn_with, audit_base, bypass_controls, owner_ddl
from tests.test_identity import AUDIENCE, IDP_KEY, TENANT, make_token, validator
from tests.test_signatures import TABLE, new_record, principal

ADMIN = "qa.admin@client.example"
REVIEWER_OID = "aaaaaaaa-0000-4000-8000-000000000001"


# ---------------------------------------------------------------------------
# Finding 1: one authentication, many signatures (21 CFR 11.200(a)(1))
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-010")
def test_each_signature_requires_its_own_authentication(app_conn):
    user = principal(REVIEWER_OID, ["EM.Reviewer"])
    first, second = new_record(app_conn), new_record(app_conn)
    sign_record(app_conn, user, TABLE, first, 1, "REVIEWED")
    with pytest.raises(ReauthenticationRequired):
        sign_record(app_conn, user, TABLE, second, 1, "REVIEWED")
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, second, 1, "REVIEWED")
    assert len(record_signatures(app_conn, TABLE, second)) == 1


@pytest.mark.req("CORE-SIG-010")
def test_authentication_reuse_is_refused_by_database_directly(app_conn):
    """Even application code that skipped the Python layer cannot reuse an authentication."""
    from datetime import datetime, timezone

    first, second = new_record(app_conn), new_record(app_conn)
    auth_time = datetime.fromtimestamp(int(time.time()) - 5, tz=timezone.utc)
    sql = "SELECT part11.sign_record(%s::regclass, %s, 1, 'REVIEWED', 'Jane Doe', 'jane', %s)"
    with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature"):
        app_conn.execute(sql, (TABLE, first, auth_time))
    with pytest.raises(psycopg.Error, match="each signature requires a new authentication"):
        with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature"):
            app_conn.execute(sql, (TABLE, second, auth_time))


# ---------------------------------------------------------------------------
# Finding 2: signing failed open without its settings
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-003")
@pytest.mark.parametrize(
    "change",
    [
        "DELETE FROM part11.setting WHERE key = 'signature_reauth_seconds'",
        "DELETE FROM part11.setting WHERE key = 'clock_skew_seconds'",
        "UPDATE part11.setting SET value = '-1' WHERE key = 'signature_reauth_seconds'",
        "UPDATE part11.setting SET value = '999999' WHERE key = 'signature_reauth_seconds'",
        "UPDATE part11.setting SET value = 'five minutes' WHERE key = 'signature_reauth_seconds'",
    ],
)
def test_signing_fails_closed_when_settings_are_missing_or_invalid(app_conn, owner_conn, change):
    with audited_transaction(owner_conn, ADMIN, reason="Test of fail-closed behavior"):
        owner_conn.execute(change)
    rid = new_record(app_conn)
    with pytest.raises(SignatureRejected, match="signing is disabled"):
        sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    assert any("signature settings" in p.problem for p in verify_controls(app_conn))


# ---------------------------------------------------------------------------
# Findings 3 and 4: machine tokens and ID tokens accepted as users
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-IAM-006")
@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"idtyp": "app"}, "application tokens"),
        ({"scp": None}, "no delegated scopes"),
        ({"scp": ""}, "no delegated scopes"),
        ({"scp": "User.Read"}, "required scope"),
    ],
)
def test_only_delegated_user_access_tokens_are_accepted(overrides, message):
    with pytest.raises(AuthenticationError, match=message):
        validator().validate(make_token(**overrides))


@pytest.mark.req("CORE-IAM-006")
def test_scopes_accepted_as_entra_string_or_okta_list():
    assert validator().validate(make_token(scp="openid access_as_user profile")).actor
    assert validator().validate(make_token(scp=["openid", "access_as_user"])).actor


@pytest.mark.req("CORE-IAM-002")
def test_overlong_token_lifetime_is_rejected():
    now = int(time.time())
    with pytest.raises(AuthenticationError, match="lifetime"):
        validator().validate(make_token(iat=now, exp=now + 30 * 86400))


@pytest.mark.req("CORE-IAM-002")
def test_authentication_after_issue_is_rejected():
    now = int(time.time())
    with pytest.raises(AuthenticationError, match="after it was issued"):
        validator().validate(make_token(iat=now - 600, auth_time=now))


# ---------------------------------------------------------------------------
# Finding 5: weak table registration
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize(
    "ddl, message",
    [
        ("CREATE TABLE public.t (id int, version int NOT NULL, is_deleted boolean NOT NULL)", "required column"),
        ("CREATE TABLE public.t (id int NOT NULL, version int NOT NULL, is_deleted boolean NOT NULL)", "primary key"),
        ("CREATE TABLE public.t (id int PRIMARY KEY, version bigint NOT NULL, is_deleted boolean NOT NULL)", "version integer"),
        ("CREATE TABLE public.t (id int PRIMARY KEY, version int NOT NULL, is_deleted boolean)", "is_deleted boolean NOT NULL"),
        ("CREATE TABLE public.t (id int, k int, version int NOT NULL, is_deleted boolean NOT NULL,"
         " PRIMARY KEY (id, k))", "single-column primary key"),
    ],
)
def test_register_table_enforces_structure(owner_conn, ddl, message):
    owner_conn.execute(ddl)
    with pytest.raises(psycopg.Error, match=message):
        owner_conn.execute("SELECT part11.register_table('public.t')")


@pytest.mark.req("CORE-REC-005")
def test_core_tables_cannot_be_registered(owner_conn):
    with pytest.raises(psycopg.Error, match="core tables cannot be registered"):
        owner_conn.execute("SELECT part11.register_table('part11.setting')")


# ---------------------------------------------------------------------------
# Finding 6: full rewrite of history after the edited entry
# ---------------------------------------------------------------------------
REWRITE_FROM_ENTRY = """
DO $$
DECLARE r record; prev text; h text;
BEGIN
    SELECT row_hash INTO prev FROM part11.audit_log WHERE id = {start} - 1;
    FOR r IN SELECT * FROM part11.audit_log WHERE id >= {start} ORDER BY id LOOP
        IF r.id = {start} THEN r.actor := 'forger@attacker.example'; END IF;
        h := part11.audit_row_hash(prev, r.id, r.occurred_at, r.actor, r.reason, r.table_name,
                                   r.record_id, r.action, r.record_version, r.old_data, r.new_data);
        UPDATE part11.audit_log SET actor = r.actor, prev_hash = prev, row_hash = h WHERE id = r.id;
        prev := h;
    END LOOP;
    UPDATE part11.chain_state SET last_hash = prev;
END $$;
"""


@pytest.mark.req("CORE-AUD-009")
def test_anchors_detect_a_full_rewrite_the_chain_alone_cannot(app_conn, owner_conn, tmp_path):
    store = JsonlAnchorStore(tmp_path / "anchors.jsonl")
    base = audit_base(app_conn)
    for _ in range(5):
        new_record(app_conn)
    create_anchor(app_conn, store)
    bypass_controls(owner_conn, ["part11.audit_log", "part11.chain_state"], REWRITE_FROM_ENTRY.format(start=base + 3))

    assert verify_audit_chain(app_conn) == []  # an internally consistent forgery
    problems = verify_anchors(app_conn, store.load())
    assert [p.entry_id for p in problems] == [base + 5]
    assert "rewritten after it was anchored" in problems[0].problem


@pytest.mark.req("CORE-AUD-009")
def test_anchors_detect_removed_entries(app_conn, owner_conn, tmp_path):
    store = JsonlAnchorStore(tmp_path / "anchors.jsonl")
    base = audit_base(app_conn)
    for _ in range(3):
        new_record(app_conn)
    create_anchor(app_conn, store)
    bypass_controls(
        owner_conn, ["part11.audit_log", "part11.chain_state"],
        f"DELETE FROM part11.audit_log WHERE id = {base + 3};"
        f" UPDATE part11.chain_state SET last_id = {base + 2},"
        f" last_hash = (SELECT row_hash FROM part11.audit_log WHERE id = {base + 2})",
    )
    assert verify_audit_chain(app_conn) == []
    problems = verify_anchors(app_conn, store.load())
    assert any("missing" in p.problem for p in problems)
    assert any("shorter than the newest anchor" in p.problem for p in problems)


@pytest.mark.req("CORE-AUD-009")
def test_anchors_verify_clean_on_untouched_history(app_conn, tmp_path):
    store = JsonlAnchorStore(tmp_path / "anchors.jsonl")
    for _ in range(2):
        new_record(app_conn)
        create_anchor(app_conn, store)
    new_record(app_conn)
    assert len(store.load()) == 2 and store.load()[0].entry_id < store.load()[1].entry_id
    assert verify_anchors(app_conn, store.load()) == []


# ---------------------------------------------------------------------------
# Control integrity (CORE-SYS-003)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-003")
def test_controls_verify_clean_on_fresh_install(app_conn):
    assert verify_controls(app_conn) == []


@pytest.mark.req("CORE-SYS-003")
def test_replication_mode_no_longer_bypasses_controls(app_conn, owner_conn):
    new_record(app_conn)
    for statement, match in [
        ("UPDATE part11.audit_log SET actor = 'x'", "append-only"),
        ("DELETE FROM em_result", "hard deletion is not permitted"),
    ]:
        with pytest.raises(psycopg.Error, match=match):
            with owner_conn.transaction():
                owner_conn.execute("SET LOCAL session_replication_role = replica")
                owner_conn.execute(statement)


@pytest.mark.req("CORE-SYS-003")
@pytest.mark.parametrize(
    "sabotage, expected",
    [
        ("ALTER TABLE part11.audit_log DISABLE TRIGGER audit_log_no_update_delete", "audit_log_no_update_delete is not enabled"),
        ("GRANT DELETE ON public.em_result TO part11_app", "holds DELETE on a regulated table"),
        ("GRANT SELECT ON public.em_result TO PUBLIC", "PUBLIC holds SELECT on a regulated table"),
        ("GRANT UPDATE ON part11.audit_log TO part11_app", "holds UPDATE on a core table"),
        ("GRANT EXECUTE ON FUNCTION part11.write_audit(text, text, text, integer, jsonb, jsonb) TO PUBLIC", "executable by PUBLIC"),
        ("ALTER FUNCTION part11.verify_audit_chain() SET search_path = public", "does not pin search_path"),
        ("GRANT CREATE ON SCHEMA part11 TO part11_app", "may create objects in the core schema"),
    ],
)
def test_verify_controls_detects_sabotage(app_conn, owner_conn, sabotage, expected):
    """An insider weakens a control under their own name: verify_controls still reports it."""
    owner_ddl(owner_conn, sabotage)
    problems = verify_controls(app_conn)
    assert any(expected in p.problem for p in problems), problems


@pytest.mark.req("CORE-SYS-003")
@pytest.mark.parametrize("sabotage, expected", [
    ("ALTER TABLE public.em_result ENABLE TRIGGER part11_after_write", "part11_after_write is not enabled ALWAYS"),
    ("DROP TRIGGER part11_no_delete ON public.em_result", "part11_no_delete is missing"),
])
def test_weakened_core_triggers_are_refused_and_reported_if_planted(app_conn, owner_conn, sabotage, expected):
    with pytest.raises(psycopg.Error, match="cannot be dropped"):
        owner_ddl(owner_conn, sabotage)
    superuser_attack(owner_conn, sabotage)
    assert any(expected in p.problem for p in verify_controls(app_conn))


@pytest.mark.req("CORE-SYS-003", "CORE-REC-005")
def test_rewrite_rule_is_refused_even_when_attributed_and_reported_if_planted(app_conn, owner_conn):
    rule = "CREATE RULE sneaky AS ON DELETE TO public.em_result DO INSTEAD NOTHING"
    with pytest.raises(psycopg.Error, match="would break the rules.*rewrite rule sneaky"):
        owner_ddl(owner_conn, rule)
    superuser_attack(owner_conn, rule)
    problems = verify_controls(app_conn)
    assert any("rewrite rule sneaky" in p.problem for p in problems), problems


# ---------------------------------------------------------------------------
# Audit trail review (CORE-AUD-010) and attribution quality (CORE-AUD-003)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-010")
def test_record_history_shows_who_what_when_why(app_conn):
    rid = new_record(app_conn, cfu=3)
    with audited_transaction(app_conn, "lab.tech@client.example", reason="Plate re-read by second analyst"):
        app_conn.execute("UPDATE em_result SET cfu = 4 WHERE id = %s", (rid,))
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 2, "REVIEWED")

    history = record_history(app_conn, TABLE, rid)
    assert [e.action for e in history] == ["INSERT", "UPDATE", "SIGN"]
    update = history[1]
    assert update.actor == "lab.tech@client.example"
    assert update.reason == "Plate re-read by second analyst"
    assert [(c.field, c.old, c.new) for c in update.changes] == [("cfu", 3, 4)]
    assert history[2].actor == REVIEWER_OID and history[2].data["meaning"] == "REVIEWED"


@pytest.mark.req("CORE-AUD-003")
@pytest.mark.parametrize("reason", ["x", "ok", "fix"])
def test_placeholder_reasons_are_refused(app_conn, reason):
    rid = new_record(app_conn)
    with pytest.raises(AuditContextError, match="5 to 2000 characters"):
        with audited_transaction(app_conn, "lab.tech@client.example", reason=reason):
            app_conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))


@pytest.mark.req("CORE-AUD-003")
def test_placeholder_reason_is_refused_by_database_directly(app_conn):
    rid = new_record(app_conn)
    with pytest.raises(psycopg.Error) as caught:
        with app_conn.transaction():
            app_conn.execute(
                "SELECT set_config('part11.actor', 'lab.tech', true), set_config('part11.reason', 'x', true),"
                " set_config('part11.txid', txid_current()::text, true)"
            )
            app_conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))
    assert caught.value.sqlstate == "P1110"  # a control refusal, not a raw constraint error


# ---------------------------------------------------------------------------
# Security event logging (CORE-SYS-004)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-004")
def test_failed_authentication_is_logged_but_reason_not_disclosed(database, caplog):
    from tests.test_api import auth, build_app

    client = TestClient(build_app(_dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)))
    with caplog.at_level(logging.WARNING, logger="part11core.security"):
        r = client.post("/em-results", headers=auth(make_token(aud="api://other")))
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid or expired token"
    assert any("authentication failed" in rec.getMessage() for rec in caplog.records)


@pytest.mark.req("CORE-SYS-004")
def test_refused_authorization_is_logged_with_actor(database, caplog):
    from tests.test_api import USER_OID, auth, build_app

    client = TestClient(build_app(_dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)))
    with caplog.at_level(logging.WARNING, logger="part11core.security"):
        assert client.get("/admin", headers=auth(make_token())).status_code == 403
    assert any(USER_OID in rec.getMessage() for rec in caplog.records)


def test_okta_preset_still_requires_delegated_scopes():
    cfg = IdentityConfig.for_okta("client.okta.com", AUDIENCE, role_map={"g": "Viewer"})
    v = TokenValidator(cfg, key_resolver=lambda token: IDP_KEY.public_key())
    token = make_token(iss=cfg.issuer, uid="00u1abcd", groups=["g"], scp=None, tid=None)
    with pytest.raises(AuthenticationError, match="no delegated scopes"):
        v.validate(token)
    assert TENANT  # Entra-only constant unused by Okta
