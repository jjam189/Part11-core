"""Regression tests for red-team round 6 against 0.9.0 (CHANGELOG 0.10.0, migration 010).

Each test reproduces a confirmed finding, or covers requirement wording the round-6 review
found without a test, and asserts the behaviour 0.10.0 provides.
"""

from __future__ import annotations

import re
import time
import uuid
from pathlib import Path

import psycopg
import pytest

from part11core import __main__ as cli
from part11core import apply_migrations, audited_transaction, db, verify_audit_chain
from part11core.db import is_safe_text
from part11core.errors import AuditContextError, MigrationIntegrityError, RetryableError, SignatureRejected
from part11core.integrity import verify_chain_independently
from part11core.review import rebaseline_table, verify_controls, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import (
    ADMIN_DSN,
    APP_PASSWORD,
    APP_ROLE,
    DBA,
    _dsn_with,
    legacy_schema,
    owner_ddl,
    superuser_attack,
)
from tests.test_signatures import REVIEWER_OID, TABLE, new_record, principal, reviewer

REPO = Path(__file__).resolve().parents[1]
TECH = "lab.tech@client.example"
BUILTINS = "built-in functions, operators, casts or types differ from their audited baseline"


def problems(conn):
    return [p.problem for p in verify_controls(conn)]


def app_dsn(database, **extra):
    return _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD, **extra)


def _write(conn, n=2):
    for i in range(n):
        with audited_transaction(conn, TECH):
            conn.execute("INSERT INTO em_result (location, cfu) VALUES (%s, 1)", (f"Room {i}",))


# ---------------------------------------------------------------------------
# The chain state (CORE-AUD-005, CORE-AUD-012)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-005")
def test_an_attributed_direct_change_to_the_chain_state_is_refused(owner_conn):
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(owner_conn, DBA, reason="CC-70: touch chain state"):
            owner_conn.execute("UPDATE part11.chain_state SET last_id = last_id")
    assert caught.value.sqlstate == "P1112"


@pytest.mark.req("CORE-AUD-005")
@pytest.mark.parametrize("change", ["rewind", "advance", "rehash"])
def test_the_owner_cannot_move_the_chain_state_even_with_the_marker(app_conn, owner_conn, change):
    _write(app_conn, 3)
    newest, newest_hash = owner_conn.execute(
        "SELECT id, row_hash FROM part11.audit_log ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = owner_conn.execute("SELECT row_hash FROM part11.audit_log WHERE id = %s",
                                       (newest - 1,)).fetchone()[0]
    target = {"rewind": (newest - 1, previous_hash), "advance": (newest + 1, newest_hash),
              "rehash": (newest, "0" * 64)}[change]
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(owner_conn, DBA, reason="CC-71: move the chain state"):
            owner_conn.execute("SELECT set_config('part11.chain_writing', txid_current()::text, true)")
            owner_conn.execute("UPDATE part11.chain_state SET last_id = %s, last_hash = %s", target)
    assert caught.value.sqlstate == "P1112"
    assert verify_audit_chain(app_conn) == [] and verify_chain_independently(app_conn) == []


@pytest.mark.req("CORE-AUD-006", "CORE-AUD-012")
def test_both_verifiers_report_a_chain_state_rewound_behind_the_controls(app_conn, owner_conn):
    _write(app_conn, 3)
    newest = owner_conn.execute("SELECT max(id) FROM part11.audit_log").fetchone()[0]
    superuser_attack(owner_conn, "ALTER TABLE part11.chain_state DISABLE TRIGGER chain_state_guard;"
                                 " UPDATE part11.chain_state SET last_id = %s,"
                                 " last_hash = (SELECT row_hash FROM part11.audit_log WHERE id = %s);"
                                 " ALTER TABLE part11.chain_state ENABLE ALWAYS TRIGGER chain_state_guard"
                                 % (newest - 1, newest - 1))
    assert verify_audit_chain(app_conn) != []
    assert any("chain state does not match the newest entry" in p.problem
               for p in verify_chain_independently(app_conn))


@pytest.mark.req("CORE-AUD-012")
def test_the_independent_verifier_raises_no_false_alarm_for_writes_committed_during_its_run(database, app_conn):
    _write(app_conn, 5)
    with psycopg.connect(app_dsn(database), autocommit=True) as writer:
        original = psycopg.Connection.execute
        state = {"wrote": False}

        def execute_then_write(self, query, *args, **kwargs):
            result = original(self, query, *args, **kwargs)
            if self is app_conn and "FROM part11.chain_state" in str(query) and not state["wrote"]:
                state["wrote"] = True
                _write(writer, 2)               # commits after the chain state was first read
            return result

        psycopg.Connection.execute = execute_then_write
        try:
            assert verify_chain_independently(app_conn) == []
        finally:
            psycopg.Connection.execute = original
    assert state["wrote"]


# ---------------------------------------------------------------------------
# Database encoding (CORE-AUD-003, CORE-SYS-001)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-001", "CORE-AUD-003")
def test_a_database_that_is_not_utf8_is_refused(app_login_role):
    name = f"part11_ascii_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE \"{name}\" ENCODING 'SQL_ASCII' LC_COLLATE 'C' LC_CTYPE 'C'"
                      " TEMPLATE template0")
    try:
        with psycopg.connect(_dsn_with(dbname=name, client_encoding="UTF8")) as conn:
            with pytest.raises(MigrationIntegrityError, match="must use UTF8 encoding"):
                apply_migrations(conn)
            assert conn.execute("SELECT to_regnamespace('part11')").fetchone()[0] is None or \
                conn.execute("SELECT count(*) FROM pg_proc WHERE pronamespace = 'part11'::regnamespace").fetchone()[0] == 0
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.mark.req("CORE-AUD-003", "CORE-SIG-012")
def test_database_library_and_readme_agree_on_every_code_point(app_conn):
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    paragraph = readme[readme.index('"Unsafe characters" are'):readme.index("The zero-width joiner and non-joiner")]
    documented = set(range(0x00, 0x20)) | set(range(0x7F, 0xA0))
    for low, high in re.findall(r"U\+([0-9A-F]+)(?: to U\+([0-9A-F]+))?", paragraph):
        documented |= set(range(int(low, 16), int(high or low, 16) + 1))
    points = [c for c in range(1, 0x110000) if not 0xD800 <= c <= 0xDFFF]
    mismatches = []
    for start in range(0, len(points), 50000):
        chunk = [chr(c) for c in points[start:start + 50000]]
        rows = app_conn.execute("SELECT c, part11.is_safe_text('a' || c || 'b') FROM unnest(%s::text[]) AS c",
                                (chunk,)).fetchall()
        for ch, in_database in rows:
            if not in_database == is_safe_text("a" + ch + "b") == (ord(ch) not in documented):
                mismatches.append(hex(ord(ch)))
    assert mismatches == []


# ---------------------------------------------------------------------------
# Expression types (CORE-REC-005)
# ---------------------------------------------------------------------------
def _expression_types():
    sql = (REPO / "src" / "part11core" / "migrations" / "009_allowlists_and_verification.sql").read_text(encoding="utf-8")
    body = re.search(r"v_expr_types oid\[\] := ARRAY\[(.*?)\]::oid\[\];", sql, re.S).group(1)
    return set(re.findall(r"'(.*?)'::regtype", body))


@pytest.mark.req("CORE-REC-005")
def test_the_published_expression_type_list_is_the_one_enforced():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    sentence = re.search(r"Types in expressions: (.*?)\.", readme, re.S).group(1)
    published = {t.strip("` ") for t in re.split(r",\s*|\s+and\s+", sentence.replace("\n", " "))}
    assert published == _expression_types()


@pytest.mark.req("CORE-REC-005")
def test_intermediate_float_and_interval_values_are_allowed_in_expressions(app_conn, owner_conn):
    owner_conn.execute(
        "CREATE TABLE public.t (id int PRIMARY KEY, taken_at timestamptz NOT NULL DEFAULT now(),"
        " due_at timestamptz DEFAULT now() + interval '7 days', cfu int CHECK (cfu::float8 >= 0),"
        " pick numeric DEFAULT round(random()::numeric, 3),"
        " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id, cfu) VALUES (1, 4)")
    assert problems(app_conn) == [] and verify_records(app_conn) == []


# ---------------------------------------------------------------------------
# Built-in fingerprint (CORE-SYS-012)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-012")
@pytest.mark.parametrize("edit", [
    "UPDATE pg_catalog.pg_operator SET oprcode = 'int4mi'::regproc WHERE oid = '+(int4,int4)'::regoperator",
    "UPDATE pg_catalog.pg_cast SET castcontext = 'i' WHERE castsource = 'int8'::regtype AND casttarget = 'int4'::regtype",
    "UPDATE pg_catalog.pg_type SET typoutput = 'int4out'::regproc WHERE oid = 'int8'::regtype",
    "UPDATE pg_catalog.pg_opclass SET opcdefault = false"
    " WHERE opcname = 'macaddr8_ops' AND opcmethod = (SELECT oid FROM pg_am WHERE amname = 'hash')",
    "UPDATE pg_catalog.pg_operator SET oprnegate = 0 WHERE oid = '<(int4,int4)'::regoperator",
    "UPDATE pg_catalog.pg_amproc SET amproc = 'btint4cmp'::regproc WHERE amproc = 'btint8cmp'::regproc",
    "UPDATE pg_catalog.pg_am SET amhandler = 'hashhandler'::regproc WHERE amname = 'btree'",
    "UPDATE pg_catalog.pg_language SET lanvalidator = 0 WHERE lanname = 'sql'",
    "UPDATE pg_catalog.pg_collation SET collisdeterministic = false WHERE collname = 'C'",
])
def test_edits_to_every_kind_of_built_in_are_reported(app_conn, owner_conn, edit):
    assert BUILTINS not in problems(app_conn)
    superuser_attack(owner_conn, edit)
    assert BUILTINS in problems(app_conn)


@pytest.mark.req("CORE-SYS-012")
def test_the_built_in_baseline_is_an_attributed_entry_using_sha256(owner_conn):
    rows = owner_conn.execute(
        "SELECT actor, reason, new_data FROM part11.audit_log WHERE table_name = 'part11.builtins'"
        " ORDER BY id").fetchall()
    assert [r[0] for r in rows] == ["migration-runner:009_allowlists_and_verification.sql",
                                    "migration-runner:010_chain_guard_and_encoding.sql"]
    assert all(r[1] for r in rows)
    assert rows[-1][2]["algorithm"] == "sha256" and re.fullmatch(r"[0-9a-f]{64}", rows[-1][2]["fingerprint"])


@pytest.mark.req("CORE-SYS-012", "CORE-SYS-001")
def test_an_upgrade_refuses_to_rebaseline_built_ins_that_already_changed(app_login_role):
    name = f"part11_bi_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "010"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)
        finally:
            db._migration_files = original
        with psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            superuser_attack(owner, "UPDATE pg_catalog.pg_proc SET provolatile = 's'"
                                    " WHERE oid = 'pg_catalog.md5(text)'::regprocedure")
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            with pytest.raises(psycopg.Error) as caught:
                apply_migrations(owner)
        assert caught.value.sqlstate == "P1309"
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


# ---------------------------------------------------------------------------
# Requirement wording the round-6 review found without a test
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-003")
def test_a_clock_allowance_over_300_seconds_disables_signing(app_conn, owner_conn):
    with audited_transaction(owner_conn, DBA, reason="CC-72: clock allowance 301"):
        owner_conn.execute("UPDATE part11.setting SET value = '301' WHERE key = 'clock_skew_seconds'")
    rid = new_record(app_conn)
    with pytest.raises(SignatureRejected, match="signing is disabled"):
        sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    assert any("signature settings" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SIG-012")
def test_signing_reports_a_lock_timeout_as_retryable(database, app_conn):
    rid = new_record(app_conn)
    with psycopg.connect(_dsn_with(dbname=database)) as holder, \
            psycopg.connect(app_dsn(database, options="-c lock_timeout=500"), autocommit=True) as signer:
        # Another session (as another request would) holds the audit-trail lock
        holder.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                       " set_config('part11.txid', txid_current()::text, true)", (DBA, "CC-73: hold the lock"))
        holder.execute("SELECT part11.lock_chain()")
        with pytest.raises(RetryableError):
            sign_record(signer, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")


@pytest.mark.req("CORE-SYS-009")
def test_cli_exits_2_when_a_statement_exceeds_the_statement_timeout(database, app_conn, capsys):
    from part11core.__main__ import main

    _write(app_conn, 200)
    assert main(["verify", "--dsn", app_dsn(database), "--statement-timeout", "1ms"]) == 2
    assert "statement timeout" in capsys.readouterr().out


@pytest.mark.req("CORE-AUD-003")
@pytest.mark.parametrize("change", ["configuration", "schema", "rebaseline"])
@pytest.mark.parametrize("reason, sqlstate", [("", "P1102"), ("CC\u000773: bell", "P1110"), ("CC1", "P1110")])
def test_configuration_schema_and_rebaseline_changes_need_a_valid_reason(owner_conn, change, reason, sqlstate):
    """Set directly, as a raw SQL client would, so the database refusal itself is tested."""
    sql = {"configuration": "UPDATE part11.setting SET value = '240' WHERE key = 'signature_reauth_seconds'",
           "schema": "ALTER TABLE public.em_result ADD COLUMN note text",
           "rebaseline": "SELECT part11.rebaseline_table('public.em_result'::regclass)"}[change]
    with pytest.raises(psycopg.Error) as caught:
        with owner_conn.transaction():
            owner_conn.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                               " set_config('part11.txid', txid_current()::text, true)", (DBA, reason))
            owner_conn.execute(sql)
    assert caught.value.sqlstate == sqlstate


@pytest.mark.req("CORE-SYS-001")
def test_upgrade_from_0_8_0_keeps_every_check_clean(app_login_role):
    name = f"part11_up08_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    dsn = app_dsn(name)
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "009"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                assert apply_migrations(owner)[-1] == "008_scope_and_detection.sql"
        finally:
            db._migration_files = original
        with legacy_schema(), psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            with audited_transaction(owner, DBA, reason="CC-74: register lots"):
                owner.execute("CREATE TABLE public.lot (id text PRIMARY KEY, qty numeric NOT NULL CHECK (qty >= 0),"
                              " meta jsonb, taken timestamptz DEFAULT now(),"
                              " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
                owner.execute("SELECT part11.register_table('public.lot')")
        with legacy_schema(), psycopg.connect(dsn, autocommit=True) as app:
            with audited_transaction(app, TECH):
                app.execute("""INSERT INTO public.lot (id, qty, meta) VALUES ('L-1', 1.50, '{"a": 1}'), ('L-2', 2, NULL)""")
            with audited_transaction(app, TECH, reason="Corrected quantity per count"):
                app.execute("UPDATE public.lot SET qty = 1.500 WHERE id = 'L-1'")
                app.execute("UPDATE public.lot SET is_deleted = true WHERE id = 'L-2'")
            sign_record(app, reviewer(), "public.lot", "L-1", 2, "REVIEWED")
        with legacy_schema(), psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            with audited_transaction(owner, DBA, reason="CC-75: add note column"):
                owner.execute("ALTER TABLE public.lot ADD COLUMN note text")
                rebaseline_table(owner, "public.lot")
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            assert apply_migrations(owner) == ["009_allowlists_and_verification.sql",
                                               "010_chain_guard_and_encoding.sql"]
        status, report = cli.run_verify(dsn, None)
        assert status == 0, {k: v for k, v in report["checks"].items() if not v["ok"]}
        with psycopg.connect(dsn, autocommit=True) as app:
            assert record_signatures(app, "public.lot", "L-1")[0].verified
            with audited_transaction(app, TECH, reason="Post-upgrade correction"):
                app.execute("UPDATE public.lot SET qty = 1.6 WHERE id = 'L-1'")
        assert cli.run_verify(dsn, None)[0] == 0
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.mark.req("CORE-SYS-003")
def test_a_missing_verification_role_is_refused_with_a_p1_code(owner_conn):
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute("ALTER ROLE part11_verify RENAME TO part11_verify_away")
        try:
            with pytest.raises(psycopg.Error) as caught:
                owner_conn.execute("SELECT part11.grant_verification_role()")
        finally:
            admin.execute("ALTER ROLE part11_verify_away RENAME TO part11_verify")
    assert caught.value.sqlstate == "P1308"


def test_untagged_tests_appear_in_the_trace(tmp_path):
    import subprocess
    import sys

    out = tmp_path / "trace.csv"
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                    "tests/test_round5_regressions.py::test_every_refusal_code_is_named_and_documented",
                    f"--trace-out={out}"], cwd=REPO, capture_output=True, text=True, timeout=120, check=False)
    assert "(no requirement),tests/test_round5_regressions.py::test_every_refusal_code_is_named_and_documented,passed" \
        in out.read_text(encoding="utf-8")



# ===========================================================================
# Application, API and concurrency (round 6)
# ===========================================================================
def _admin():
    return psycopg.connect(ADMIN_DSN, autocommit=True)


@pytest.mark.req("CORE-SYS-003")
def test_public_execute_on_verification_functions_is_reported_without_a_verify_role(app_conn, owner_conn):
    owner_conn.execute("GRANT EXECUTE ON FUNCTION part11.verify_records() TO PUBLIC")
    with _admin() as admin:
        admin.execute("ALTER ROLE part11_verify RENAME TO part11_verify_away")
        try:
            found = [(p.object_name, p.problem) for p in verify_controls(app_conn)]
        finally:
            admin.execute("ALTER ROLE part11_verify_away RENAME TO part11_verify")
    assert ("verify_records()", "core function is executable by PUBLIC") in found


@pytest.mark.req("CORE-AUD-006", "CORE-SYS-004")
def test_audited_transactions_wait_at_most_30_seconds_for_a_lock_unless_set(database):
    with psycopg.connect(app_dsn(database), autocommit=True) as conn:
        with audited_transaction(conn, TECH):
            assert conn.execute("SHOW lock_timeout").fetchone()[0] == "30s"
        conn.execute("SET lock_timeout = '2s'")
        with audited_transaction(conn, TECH):
            assert conn.execute("SHOW lock_timeout").fetchone()[0] == "2s"


@pytest.mark.req("CORE-SYS-004")
def test_a_reader_blocking_a_schema_change_ends_it_instead_of_stalling_writers(database, owner_conn):
    with psycopg.connect(app_dsn(database)) as reader:
        reader.execute("SELECT count(*) FROM em_result")        # holds ACCESS SHARE until it ends
        owner_conn.execute("SET lock_timeout = '1s'")
        with pytest.raises(psycopg.errors.LockNotAvailable):
            owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text")
        reader.rollback()


@pytest.mark.req("CORE-AUD-002", "CORE-SYS-004")
def test_signing_inside_an_open_audited_block_is_refused_at_once(database, app_conn):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    rid = new_record(app_conn)
    part11 = Part11(validator=validator(), dsn=app_dsn(database))
    user = principal(REVIEWER_OID, ["EM.Reviewer"])
    with part11.audited(user) as conn:
        conn.execute("SELECT cfu FROM em_result WHERE id = %s", (rid,))
        with pytest.raises(HTTPException) as caught:
            part11.sign(user, TABLE, rid, 1, "REVIEWED")
    assert caught.value.status_code == 422 and "already open" in caught.value.detail
    assert record_signatures(app_conn, TABLE, rid) == []


@pytest.mark.req("CORE-SYS-004")
def test_an_audited_write_that_times_out_waiting_for_the_audit_trail_lock_is_503(database, app_conn):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    rid = new_record(app_conn)
    part11 = Part11(validator=validator(), dsn=app_dsn(database, options="-c statement_timeout=500"))
    with psycopg.connect(_dsn_with(dbname=database)) as holder:   # another request holds the lock
        holder.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                       " set_config('part11.txid', txid_current()::text, true)", (DBA, "CC-80: hold the lock"))
        holder.execute("SELECT part11.lock_chain()")
        with pytest.raises(HTTPException) as caught:
            with part11.audited(principal(REVIEWER_OID, ["EM.Reviewer"]), reason="Plate re-read") as conn:
                conn.execute("UPDATE em_result SET cfu = 5 WHERE id = %s", (rid,))
    assert caught.value.status_code == 503


@pytest.mark.req("CORE-SYS-009")
def test_cli_exits_2_when_the_whole_run_passes_its_deadline():
    import json
    import socket
    import subprocess
    import sys

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)                                   # accepts, never answers: a stalled server
    try:
        start = time.monotonic()
        done = subprocess.run(
            [sys.executable, "-m", "part11core", "verify", "--deadline", "3s",
             "--dsn", f"host=127.0.0.1 port={listener.getsockname()[1]} user=x dbname=x"],
            capture_output=True, text=True, timeout=60, cwd=REPO)
        assert done.returncode == 2 and time.monotonic() - start < 15
        assert json.loads(done.stdout)["ok"] is False
    finally:
        listener.close()


@pytest.mark.req("CORE-SYS-009")
@pytest.mark.parametrize("option", ["--statement-timeout", "--lock-timeout", "--deadline"])
@pytest.mark.parametrize("value", ["-1", "soon", "0"])
def test_cli_refuses_unusable_timeouts_with_exit_2(database, capsys, option, value):
    import json

    from part11core.__main__ import main

    assert main(["verify", "--dsn", app_dsn(database), option, value]) == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False


@pytest.mark.req("CORE-IAM-003")
def test_a_token_whose_actor_the_audit_trail_would_refuse_is_refused(monkeypatch):
    from part11core.errors import AuthenticationError
    from tests import test_identity as ti

    with pytest.raises(AuthenticationError, match="not a valid identifier"):
        ti.validator().validate(ti.make_token(oid="userㅤone"))


@pytest.mark.req("CORE-AUD-002")
def test_pipeline_mode_is_refused_with_an_accurate_message(app_conn):
    with app_conn.pipeline():
        with pytest.raises(AuditContextError, match="pipeline mode"):
            with audited_transaction(app_conn, TECH):
                pass


@pytest.mark.req("CORE-AUD-002")
def test_a_psycopg_rollback_inside_the_block_is_reported(app_conn):
    with pytest.raises(AuditContextError, match="rolled back; nothing was saved"):
        with audited_transaction(app_conn, TECH):
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('R', 1)")
            raise psycopg.Rollback()
    assert app_conn.execute("SELECT count(*) FROM em_result").fetchone()[0] == 0


@pytest.mark.req("CORE-AUD-005")
def test_the_audit_trail_lock_needs_an_attributed_transaction(app_conn):
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        with app_conn.transaction():
            app_conn.execute("SELECT part11.lock_chain()")


@pytest.mark.req("CORE-SYS-001", "CORE-SYS-004")
def test_the_library_refuses_a_database_not_yet_migrated_and_the_api_answers_503(app_login_role):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    name = f"part11_old_{uuid.uuid4().hex[:10]}"
    with _admin() as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "009"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)
        finally:
            db._migration_files = original
        with psycopg.connect(app_dsn(name), autocommit=True) as app:
            with pytest.raises(MigrationIntegrityError, match="not been migrated"):
                with audited_transaction(app, TECH):
                    pass
        part11 = Part11(validator=validator(), dsn=app_dsn(name))
        with pytest.raises(HTTPException) as caught:
            with part11.audited(principal(REVIEWER_OID, ["EM.Reviewer"])):
                pass
        assert caught.value.status_code == 503
    finally:
        with _admin() as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.mark.req("CORE-SYS-004")
def test_an_idle_timeout_inside_an_audited_block_is_422(database):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    part11 = Part11(validator=validator(), dsn=app_dsn(database))
    with pytest.raises(HTTPException) as caught:
        with part11.audited(principal(REVIEWER_OID, ["EM.Reviewer"])):
            raise psycopg.errors.IdleInTransactionSessionTimeout("simulated")
    assert caught.value.status_code == 422 and "rolled back" in caught.value.detail


@pytest.mark.req("CORE-SYS-011")
def test_prepared_transactions_are_deployment_warnings():
    from part11core.review import verify_deployment

    class Result:
        def __init__(self, row):
            self.row = row

        def fetchone(self):
            return self.row

    class Conn:
        def execute(self, sql, *args):
            if "nspowner" in sql:
                return Result(("part11_owner", False, False))
            if "to_regrole" in sql:
                return Result((False,))
            return Result((10, 1))                 # max_prepared_transactions, prepared open

    items = {w.item for w in verify_deployment(Conn())}
    assert {"max_prepared_transactions", "pg_prepared_xacts"} <= items


@pytest.mark.req("CORE-SYS-011")
def test_the_test_server_raises_no_prepared_transaction_warning(app_conn):
    from part11core.review import verify_deployment

    assert app_conn.execute("SHOW max_prepared_transactions").fetchone()[0] == "0"
    assert not {"max_prepared_transactions", "pg_prepared_xacts"} & {w.item for w in verify_deployment(app_conn)}


# ===========================================================================
# Change control gaps (round 6)
# ===========================================================================
@pytest.mark.req("CORE-SYS-008")
def test_dropping_a_statistics_object_needs_attribution(owner_conn):
    owner_ddl(owner_conn, "CREATE STATISTICS public.em_s (ndistinct) ON cfu, location FROM public.em_result")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("DROP STATISTICS public.em_s")
    owner_ddl(owner_conn, "DROP STATISTICS public.em_s", reason="CC-81: drop statistics")


@pytest.mark.req("CORE-SYS-008")
@pytest.mark.parametrize("owned", [True, False])
def test_a_sequence_feeding_a_regulated_default_is_change_controlled(owner_conn, owned):
    owner_conn.execute("CREATE SEQUENCE public.lot_no")
    owner_conn.execute("CREATE TABLE public.t (id bigint PRIMARY KEY DEFAULT nextval('public.lot_no'),"
                       " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    owner_conn.execute("GRANT USAGE ON SEQUENCE public.lot_no TO part11_app")
    if owned:
        owner_conn.execute("ALTER SEQUENCE public.lot_no OWNED BY public.t.id")
    owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")
    for ddl in ("ALTER SEQUENCE public.lot_no OWNED BY NONE", "ALTER SEQUENCE public.lot_no RESTART WITH 1000"):
        with pytest.raises(psycopg.Error, match="no user is attributed"):
            owner_conn.execute(ddl)


@pytest.mark.req("CORE-SYS-008")
@pytest.mark.parametrize("ddl", ["ALTER SCHEMA part11 OWNER TO postgres", "COMMENT ON SCHEMA part11 IS 'x'"])
def test_changes_to_the_core_schema_itself_need_attribution(owner_conn, ddl):
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute(ddl)


@pytest.mark.req("CORE-REC-005", "CORE-SYS-008")
def test_a_statistics_object_in_pg_catalog_is_held_to_the_rules(owner_conn):
    owner_conn.execute("CREATE FUNCTION public.f(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1'")
    with pytest.raises(psycopg.Error, match="statistics object on expressions|not built in"):
        owner_ddl(owner_conn, "CREATE STATISTICS pg_catalog.p11_s ON (public.f(cfu)), location FROM public.em_result")


@pytest.mark.req("CORE-REC-006", "CORE-SYS-008")
def test_columns_of_a_regulated_table_cannot_be_renamed(owner_conn):
    with pytest.raises(psycopg.Error) as caught:
        owner_ddl(owner_conn, "ALTER TABLE public.em_result RENAME COLUMN location TO place")
    assert caught.value.sqlstate == "P1303" and "cannot be renamed" in str(caught.value)


# ===========================================================================
# Rebaseline and value-change detection (round 6)
# ===========================================================================
@pytest.mark.req("CORE-AUD-011")
def test_a_tampered_value_cannot_be_laundered_through_a_rename_and_rebaseline(app_conn, owner_conn):
    rid = new_record(app_conn)
    superuser_attack(owner_conn, "ALTER TABLE public.em_result DISABLE TRIGGER part11_before_write;"
                                 " ALTER TABLE public.em_result DISABLE TRIGGER part11_after_write;"
                                 f" UPDATE public.em_result SET location = 'Grade A' WHERE id = '{rid}';"
                                 " ALTER TABLE public.em_result ENABLE ALWAYS TRIGGER part11_before_write;"
                                 " ALTER TABLE public.em_result ENABLE ALWAYS TRIGGER part11_after_write")
    assert verify_records(app_conn) != []
    # Behind the controls the column is renamed; an attributed change then records the new
    # structure, and a rebaseline would absorb the tampered value under the new name
    superuser_attack(owner_conn, "ALTER TABLE public.em_result RENAME COLUMN location TO place")
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(owner_conn, DBA, reason="CC-82: rebaseline"):
            rebaseline_table(owner_conn, "public.em_result")
    assert caught.value.sqlstate == "P1302"
    assert verify_records(app_conn) != []


@pytest.mark.req("CORE-AUD-011", "CORE-REC-002")
def test_a_tampered_version_cannot_be_rebaselined(app_conn, owner_conn):
    rid = new_record(app_conn)
    superuser_attack(owner_conn, "ALTER TABLE public.em_result DISABLE TRIGGER part11_before_write;"
                                 " ALTER TABLE public.em_result DISABLE TRIGGER part11_after_write;"
                                 f" UPDATE public.em_result SET version = 2 WHERE id = '{rid}';"
                                 " ALTER TABLE public.em_result ENABLE ALWAYS TRIGGER part11_before_write;"
                                 " ALTER TABLE public.em_result ENABLE ALWAYS TRIGGER part11_after_write")
    with pytest.raises(psycopg.Error) as caught:
        owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text")
    assert caught.value.sqlstate == "P1307"
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(owner_conn, DBA, reason="CC-83: rebaseline"):
            rebaseline_table(owner_conn, "public.em_result")
    assert caught.value.sqlstate == "P1302"


@pytest.mark.req("CORE-REC-003", "CORE-SYS-008")
@pytest.mark.parametrize("ddl", [
    "ALTER TABLE public.t ALTER COLUMN id TYPE text USING lower(id)",
    "ALTER TABLE public.t ALTER COLUMN id TYPE uuid USING id::uuid",
])
def test_a_schema_change_that_rewrites_record_ids_is_refused(app_conn, owner_conn, ddl):
    owner_conn.execute("CREATE TABLE public.t (id text PRIMARY KEY, version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id) VALUES ('A1B2C3D4-0000-4000-8000-00000000000A')")
    with pytest.raises(psycopg.Error) as caught:
        owner_ddl(owner_conn, ddl)
    assert caught.value.sqlstate == "P1307"


@pytest.mark.req("CORE-SYS-010")
@pytest.mark.parametrize("command", ["CLUSTER public.em_result USING em_result_pkey",
                                     "REINDEX INDEX CONCURRENTLY public.em_result_pkey"])
def test_index_maintenance_raises_no_false_structure_alarm(app_conn, owner_conn, command):
    owner_ddl(owner_conn, "CREATE INDEX em_a ON public.em_result (location)")
    owner_ddl(owner_conn, "CREATE INDEX em_b ON public.em_result (cfu)")
    for _ in range(3):
        new_record(app_conn)
    if command.startswith("CLUSTER"):
        owner_ddl(owner_conn, command)
    else:
        owner_conn.execute(command)
    assert problems(app_conn) == []


@pytest.mark.req("CORE-SYS-010")
def test_renaming_the_owning_role_raises_no_false_structure_alarm(app_conn, owner_conn):
    with _admin() as admin:
        admin.execute("DROP ROLE IF EXISTS p11_owner_a")
        admin.execute("DROP ROLE IF EXISTS p11_owner_b")
        admin.execute("CREATE ROLE p11_owner_a")
    try:
        owner_conn.execute("CREATE TABLE public.t (id int PRIMARY KEY, version int NOT NULL DEFAULT 1,"
                           " is_deleted boolean NOT NULL DEFAULT false)")
        owner_conn.execute("ALTER TABLE public.t OWNER TO p11_owner_a")
        owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")
        with _admin() as admin:
            admin.execute("ALTER ROLE p11_owner_a RENAME TO p11_owner_b")
        assert problems(app_conn) == []
    finally:
        owner_conn.execute("DO $$ BEGIN IF to_regrole('p11_owner_b') IS NOT NULL THEN"
                           " EXECUTE 'REASSIGN OWNED BY p11_owner_b TO postgres'; END IF; END $$")
        with _admin() as admin:
            for role in ("p11_owner_a", "p11_owner_b"):
                admin.execute(f"DO $$ BEGIN IF to_regrole('{role}') IS NOT NULL THEN"
                              f" EXECUTE 'REASSIGN OWNED BY {role} TO postgres'; EXECUTE 'DROP OWNED BY {role}';"
                              f" EXECUTE 'DROP ROLE {role}'; END IF; END $$")


@pytest.mark.req("CORE-SYS-008")
def test_a_dollar_quote_tag_with_non_ascii_letters_does_not_refuse_an_index(app_conn, owner_conn):
    owner_ddl(owner_conn, "CREATE INDEX em_c1 ON public.em_result (cfu) WHERE location <> $é$index concurrently$é$")
    assert problems(app_conn) == []


# ===========================================================================
# Catalog edits that hide code or switch off enforcement (round 6)
# ===========================================================================
def _catalog_edit(owner_conn, sql):
    with owner_conn.transaction():
        owner_conn.execute(sql)


@pytest.mark.req("CORE-SYS-010", "CORE-REC-005")
def test_an_internal_trigger_repointed_at_user_code_is_reported(app_conn, owner_conn):
    owner_conn.execute("CREATE TABLE public.note (id int PRIMARY KEY, result_id uuid REFERENCES public.em_result (id))")
    owner_conn.execute("CREATE FUNCTION public.bump() RETURNS trigger LANGUAGE plpgsql AS"
                       " 'BEGIN NEW.cfu := NEW.cfu + 100; RETURN NEW; END'")
    assert problems(app_conn) == []                      # a foreign key from another table is fine
    _catalog_edit(owner_conn, "UPDATE pg_catalog.pg_trigger SET tgfoid = 'public.bump()'::regprocedure,"
                              " tgtype = 1 | 2 | 4 | 16 WHERE oid = (SELECT min(oid) FROM pg_catalog.pg_trigger"
                              " WHERE tgrelid = 'public.em_result'::regclass AND tgisinternal)")
    assert any("not a foreign key trigger" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-010", "CORE-REC-005")
def test_a_user_trigger_marked_internal_is_reported(app_conn, owner_conn):
    owner_conn.execute("CREATE FUNCTION public.bump() RETURNS trigger LANGUAGE plpgsql AS"
                       " 'BEGIN NEW.cfu := NEW.cfu + 100; RETURN NEW; END'")
    superuser_attack(owner_conn, "CREATE TRIGGER zz BEFORE INSERT OR UPDATE ON public.em_result"
                                 " FOR EACH ROW EXECUTE FUNCTION public.bump()")
    _catalog_edit(owner_conn, "UPDATE pg_catalog.pg_trigger SET tgisinternal = true WHERE tgname = 'zz';"
                              " DELETE FROM pg_catalog.pg_depend WHERE classid = 'pg_trigger'::regclass"
                              " AND objid = (SELECT oid FROM pg_catalog.pg_trigger WHERE tgname = 'zz')"
                              " AND refclassid = 'pg_proc'::regclass")
    assert any("has internal trigger zz, which is not a foreign key trigger" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-010", "CORE-REC-005")
def test_a_rule_renamed_to_return_is_reported(app_conn, owner_conn):
    superuser_attack(owner_conn, "CREATE RULE r AS ON UPDATE TO public.em_result DO INSTEAD NOTHING")
    _catalog_edit(owner_conn, "UPDATE pg_catalog.pg_rewrite SET rulename = '_RETURN' WHERE rulename = 'r'")
    assert any('has rewrite rule "_RETURN"' in p for p in problems(app_conn)), problems(app_conn)


@pytest.mark.req("CORE-SYS-010", "CORE-REC-005")
def test_a_primary_key_that_stops_enforcing_uniqueness_immediately_is_reported(app_conn, owner_conn):
    _catalog_edit(owner_conn, "UPDATE pg_catalog.pg_index SET indimmediate = false"
                              " WHERE indexrelid = 'public.em_result_pkey'::regclass")
    assert any("does not enforce uniqueness immediately" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-003", "CORE-SYS-010", "CORE-REC-005")
def test_a_disabled_foreign_key_trigger_and_a_dangling_reference_are_reported(app_conn, owner_conn):
    owner_conn.execute("CREATE TABLE public.plate (id uuid PRIMARY KEY DEFAULT gen_random_uuid(),"
                       " result_id uuid REFERENCES public.em_result (id), version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    owner_ddl(owner_conn, "SELECT part11.register_table('public.plate')")
    with pytest.raises(psycopg.Error, match="disabled foreign key trigger|cannot be dropped or disabled"):
        owner_ddl(owner_conn, "ALTER TABLE public.plate DISABLE TRIGGER ALL")
    fk_trigger = owner_conn.execute("SELECT tgname FROM pg_trigger WHERE tgrelid = 'public.plate'::regclass"
                                    " AND tgisinternal LIMIT 1").fetchone()[0]
    with pytest.raises(psycopg.Error, match="disabled foreign key trigger"):
        owner_ddl(owner_conn, f'ALTER TABLE public.plate DISABLE TRIGGER "{fk_trigger}"')
    _catalog_edit(owner_conn, "UPDATE pg_catalog.pg_trigger SET tgenabled = 'D'"
                              " WHERE tgrelid = 'public.plate'::regclass AND tgisinternal")
    assert any("disabled foreign key trigger" in p for p in problems(app_conn))
    _catalog_edit(owner_conn, "UPDATE pg_catalog.pg_trigger SET tgenabled = 'O'"
                              " WHERE tgrelid = 'public.plate'::regclass AND tgisinternal")
    with owner_conn.transaction():
        owner_conn.execute("SET LOCAL session_replication_role = replica")
        owner_conn.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', '', true),"
                           " set_config('part11.txid', txid_current()::text, true)", (TECH,))
        owner_conn.execute("INSERT INTO public.plate (result_id) VALUES (gen_random_uuid())")
    assert any("has rows that reference no existing row" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-003")
def test_replication_mode_set_as_a_database_default_is_reported(database, app_conn, owner_conn):
    owner_conn.execute(f'ALTER DATABASE "{database}" SET session_replication_role = replica')
    try:
        assert any("replication mode" in p for p in problems(app_conn))
    finally:
        owner_conn.execute(f'ALTER DATABASE "{database}" RESET session_replication_role')


@pytest.mark.req("CORE-SIG-004", "CORE-SYS-003")
def test_signatures_whose_meaning_was_removed_stay_visible_and_are_reported(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    with owner_conn.transaction():
        owner_conn.execute("SET LOCAL session_replication_role = replica")    # foreign keys off
        owner_conn.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                           " set_config('part11.txid', txid_current()::text, true)", (DBA, "CC-84: remove a meaning"))
        owner_conn.execute("DELETE FROM part11.signature_exclusion")
        owner_conn.execute("DELETE FROM part11.signature_meaning WHERE code = 'REVIEWED'")
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert "no longer configured" in sig.meaning_display
    assert any("meaning REVIEWED, which is no longer configured" in p for p in problems(app_conn))


@pytest.mark.req("CORE-REC-005", "CORE-SYS-008")
def test_a_default_operator_class_for_a_built_in_type_is_refused_and_reported(app_conn, owner_conn):
    owner_conn.execute("CREATE FUNCTION public.jp_cmp(jsonpath, jsonpath) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 0'")
    owner_conn.execute("CREATE FUNCTION public.jp_eq(jsonpath, jsonpath) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true'")
    owner_conn.execute("CREATE OPERATOR public.= (LEFTARG = jsonpath, RIGHTARG = jsonpath, FUNCTION = public.jp_eq)")
    opclass = ("CREATE OPERATOR CLASS public.jp_ops DEFAULT FOR TYPE jsonpath USING btree AS"
               " OPERATOR 3 public.=, FUNCTION 1 public.jp_cmp(jsonpath, jsonpath)")
    with pytest.raises(psycopg.Error, match="default operator class for a built-in type"):
        owner_conn.execute(opclass)
    superuser_attack(owner_conn, opclass)
    assert any("default operator class" in p for p in problems(app_conn))


# ===========================================================================
# Expressions that depend on the session (round 6)
# ===========================================================================
@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("column, expected", [
    ("taken_at timestamptz, start_at timestamptz, CHECK (age(taken_at, start_at) < interval '30 days')", "age"),
    ("taken_at timestamptz, taken_on date GENERATED ALWAYS AS ((taken_at AT TIME ZONE 'EST')::date) STORED",
     "not a constant full zone name"),
    ("taken_at timestamptz, zone text, CHECK ((taken_at AT TIME ZONE zone) IS NOT NULL)", "not a constant full zone name"),
    ("taken_on date CHECK (taken_on <= CURRENT_DATE)", "sql value function"),
    ("p text DEFAULT ('{2026-03-04}'::date[])::text", "session-dependent text conversion"),
    ("p text CHECK ((p::point)[0] > 0)", "type point"),
])
def test_expressions_that_depend_on_the_session_are_refused(owner_conn, column, expected):
    owner_conn.execute(f"CREATE TABLE public.t (id int PRIMARY KEY, {column}, version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    with pytest.raises(psycopg.Error, match=expected):
        owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")


@pytest.mark.req("CORE-REC-005")
def test_fixed_zones_session_defaults_and_numeric_conversions_beside_dates_are_allowed(app_conn, owner_conn):
    owner_conn.execute(
        "CREATE TABLE public.t (id int PRIMARY KEY, taken_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        " start_at timestamptz, meta jsonb,"
        " taken_on date GENERATED ALWAYS AS ((taken_at AT TIME ZONE 'UTC')::date) STORED,"
        " local_on date GENERATED ALWAYS AS ((taken_at AT TIME ZONE 'America/New_York')::date) STORED,"
        " created_by text DEFAULT current_user, created_on date DEFAULT CURRENT_DATE,"
        " CHECK (start_at IS NULL OR (taken_at >= start_at AND (meta ->> 'temp_c')::numeric BETWEEN 20 AND 37)),"
        " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    owner_conn.execute("CREATE INDEX t_month ON public.t (date_trunc('month', taken_at, 'UTC'))")
    owner_conn.execute("CREATE INDEX t_pos ON public.t (position('x' IN created_by))")
    owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id, start_at, meta) VALUES (1, now() - interval '1 day', '{\"temp_c\": 30}')")
    assert problems(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-REC-005")
def test_a_generated_id_column_is_refused(owner_conn):
    owner_conn.execute("CREATE TABLE public.t (code text, id text GENERATED ALWAYS AS (upper(code)) STORED PRIMARY KEY,"
                       " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    with pytest.raises(psycopg.Error, match="id cannot be a generated column"):
        owner_ddl(owner_conn, "SELECT part11.register_table('public.t')")


@pytest.mark.req("CORE-REC-005", "CORE-SYS-008")
def test_a_remediated_upgrade_problem_cannot_come_back(app_login_role):
    """A 0.8.0 table with a constraint and an index that later rules refuse: each accepted
    problem names its object, so a new object with the same problem is refused, and once an
    object is dropped its problem cannot be reintroduced."""
    name = f"part11_acc_{uuid.uuid4().hex[:10]}"
    with _admin() as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "009"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)
        finally:
            db._migration_files = original
        with legacy_schema(), psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            owner.execute("CREATE TABLE public.t (id int PRIMARY KEY, code text,"
                          " CONSTRAINT c1 CHECK (quote_literal(code) <> ''),"
                          " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
            owner.execute("CREATE INDEX i1 ON public.t (quote_literal(code))")
            owner_ddl(owner, "SELECT part11.register_table('public.t')")
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            apply_migrations(owner)
        with psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            with pytest.raises(psycopg.Error, match="in index i2"):
                owner_ddl(owner, "CREATE INDEX i2 ON public.t (quote_literal(code))")
            with pytest.raises(psycopg.Error, match="in constraint c2"):
                owner_ddl(owner, "ALTER TABLE public.t ADD CONSTRAINT c2 CHECK (quote_literal(code) <> 'x')")
            owner_ddl(owner, "DROP INDEX public.i1", reason="CC-85: remove the refused index")
            with pytest.raises(psycopg.Error, match="in index i1"):
                owner_ddl(owner, "CREATE INDEX i1 ON public.t (quote_literal(code))")
            owner_ddl(owner, "ALTER TABLE public.t DROP CONSTRAINT c1", reason="CC-86: remove the refused check")
            with pytest.raises(psycopg.Error, match="in constraint c1"):
                owner_ddl(owner, "ALTER TABLE public.t ADD CONSTRAINT c1 CHECK (quote_literal(code) <> '')")
            with psycopg.connect(app_dsn(name), autocommit=True) as app:
                assert problems(app) == []
    finally:
        with _admin() as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.mark.req("CORE-SYS-003", "CORE-SYS-008", "CORE-SYS-012")
def test_while_built_ins_differ_the_rules_are_not_trusted_and_schema_changes_are_refused(app_conn, owner_conn):
    superuser_attack(owner_conn, "UPDATE pg_catalog.pg_operator SET oprcode = 'int4mi'::regproc"
                                 " WHERE oid = '+(int4,int4)'::regoperator")
    found = problems(app_conn)                       # finishes: the rules check is not run
    assert BUILTINS in found
    assert any("regulated-table rules not checked" in p for p in found)
    with pytest.raises(psycopg.Error) as caught:
        owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text")
    assert caught.value.sqlstate == "P1309"
    superuser_attack(owner_conn, "UPDATE pg_catalog.pg_operator SET oprcode = 'int4pl'::regproc"
                                 " WHERE oid = '+(int4,int4)'::regoperator")
    assert problems(app_conn) == []
