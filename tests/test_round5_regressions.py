"""Regression tests for red-team round 5 against 0.8.0 (CHANGELOG 0.9.0, migration 009).

Each test reproduces a confirmed finding, or covers requirement wording the round-5 review
found without a test, and asserts the behaviour 0.9.0 provides.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest

from part11core import AuditContextError, apply_migrations, audited_transaction, db
from part11core.db import is_safe_text
from part11core.errors import MigrationIntegrityError
from part11core.integrity import verify_chain_independently, verify_migration_ledger
from part11core.review import rebaseline_table, record_history, verify_controls, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import (
    ADMIN_DSN,
    APP_PASSWORD,
    APP_ROLE,
    DBA,
    _dsn_with,
    bypass_controls,
    legacy_schema,
    owner_ddl,
    superuser_attack,
)
from tests.test_signatures import REVIEWER_OID, TABLE, new_record, principal, reviewer

REPO = Path(__file__).resolve().parents[1]
TECH = "lab.tech@client.example"
TABLE_DDL = "(id int PRIMARY KEY, cfu int NOT NULL, version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)"


def problems(conn):
    return [p.problem for p in verify_controls(conn)]


def register(owner_conn, table, reason="CC-50: register table"):
    owner_ddl(owner_conn, f"SELECT part11.register_table('{table}')", reason=reason)


def app_dsn(database):
    return _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)


def catalog_edit(owner_conn, sql):
    """A superuser editing the system catalogs directly (allow_system_table_mods is not needed
    for pg_class and pg_proc updates by a superuser)."""
    with owner_conn.transaction():
        owner_conn.execute(sql)


# ---------------------------------------------------------------------------
# Superuser catalog edits (CORE-SYS-003, CORE-SYS-010)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-003", "CORE-SYS-010")
@pytest.mark.parametrize("table, flag", [
    ("public.em_result", "relchecks = 0"),
    ("public.em_result", "relhastriggers = false"),
    ("public.em_result", "relhasindex = false"),
    ("part11.audit_log", "relhastriggers = false"),
])
def test_cached_catalog_flags_that_disable_enforcement_are_reported(app_conn, owner_conn, table, flag):
    catalog_edit(owner_conn, f"UPDATE pg_catalog.pg_class SET {flag} WHERE oid = '{table}'::regclass")
    assert any("cached catalog flags" in p for p in problems(app_conn)), problems(app_conn)


@pytest.mark.req("CORE-SYS-012")
@pytest.mark.parametrize("edit", [
    "CREATE OR REPLACE FUNCTION pg_catalog.round(numeric) RETURNS numeric LANGUAGE sql IMMUTABLE AS 'SELECT 42::numeric'",
    "UPDATE pg_catalog.pg_proc SET provolatile = 's' WHERE oid = 'pg_catalog.set_config(text, text, boolean)'::regprocedure",
    "UPDATE pg_catalog.pg_proc SET prosrc = 'numeric_ceil' WHERE oid = 'pg_catalog.round(numeric, integer)'::regprocedure",
])
def test_redefined_built_ins_are_reported(app_conn, owner_conn, edit):
    superuser_attack(owner_conn, edit)
    assert "built-in functions, operators, casts or types differ from their audited baseline" in problems(app_conn)


@pytest.mark.req("CORE-SYS-008")
def test_pg_catalog_ddl_requires_attribution_and_is_audited(app_conn, owner_conn):
    ddl = "CREATE FUNCTION pg_catalog.p11_probe() RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1'"
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute(ddl)
    owner_ddl(owner_conn, ddl, reason="CC-51: approved catalog change")
    entry = app_conn.execute("SELECT new_data FROM part11.audit_log WHERE action = 'DDL'"
                             " ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert entry["pg_catalog"] is True and "p11_probe" in entry["object_identity"]


@pytest.mark.req("CORE-SYS-012")
def test_an_administrator_can_rebaseline_built_ins_after_an_upgrade(app_conn, owner_conn):
    superuser_attack(owner_conn, "CREATE FUNCTION pg_catalog.p11_extra() RETURNS int LANGUAGE sql AS 'SELECT 1'")
    assert problems(app_conn) == []          # a new function changes no existing built-in
    superuser_attack(owner_conn, "COMMENT ON FUNCTION pg_catalog.p11_extra() IS 'x'")
    catalog_edit(owner_conn, "UPDATE pg_catalog.pg_proc SET procost = procost WHERE proname = 'abs'")
    assert problems(app_conn) == []          # cost is not part of behaviour
    superuser_attack(owner_conn, "UPDATE pg_catalog.pg_proc SET provolatile = 's' WHERE proname = 'md5'")
    assert problems(app_conn) != []
    with audited_transaction(owner_conn, DBA, reason="CC-52: rebaseline built-ins after upgrade"):
        owner_conn.execute("SELECT part11.rebaseline_builtins()")
    assert problems(app_conn) == []


# ---------------------------------------------------------------------------
# Regulated-table rules: allowlists (CORE-REC-005)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("setup, ddl, expected", [
    ("CREATE FUNCTION public.v(text) RETURNS boolean LANGUAGE plpgsql AS 'BEGIN RETURN true; END';"
     " CREATE DOMAIN public.checked AS text CHECK (public.v(VALUE))",
     "ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (pg_input_is_valid(location, 'public.checked'))",
     "pg_input_is_valid, which is not on the allowlist"),
    (None,
     "ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (satisfies_hash_partition(0, 1, 0, cfu))",
     "satisfies_hash_partition, which is not on the allowlist"),
    ("CREATE TEXT SEARCH CONFIGURATION public.cfg (COPY = pg_catalog.simple)",
     "ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (to_tsvector('public.cfg', location) IS NOT NULL)",
     "to_tsvector, which is not on the allowlist"),
    (None,
     "ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (location::regclass IS NOT NULL)",
     "type regclass, which is not on the allowlist"),
    (None,
     "ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (to_char(cfu, '999') <> '')",
     "to_char, which is not on the allowlist"),
    (None,
     "ALTER TABLE public.em_result ADD COLUMN at_text text CHECK (at_text::timestamptz > '2020-01-01')",
     "session-dependent text conversion"),
    (None,
     "ALTER TABLE public.em_result ADD COLUMN taken date CHECK (taken < now())",
     "not built in and immutable"),
])
def test_expressions_outside_the_allowlist_are_refused(app_conn, owner_conn, setup, ddl, expected):
    if setup:
        owner_conn.execute(setup)
    with pytest.raises(psycopg.Error, match=expected):
        owner_ddl(owner_conn, ddl)
    assert problems(app_conn) == []


@pytest.mark.req("CORE-REC-005")
def test_common_constraints_and_defaults_remain_allowed(app_conn, owner_conn):
    owner_conn.execute(
        "CREATE TABLE public.t (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, serial_no serial,"
        " taken_at timestamptz NOT NULL DEFAULT now(),"
        " ref uuid DEFAULT gen_random_uuid(), utc_at timestamp DEFAULT (now() AT TIME ZONE 'UTC'), code text NOT NULL CHECK (code ~ '^[A-Z]{2}-[0-9]{4}$'),"
        " cfu int NOT NULL CHECK (cfu BETWEEN 0 AND 500), grade text CHECK (grade IN ('A', 'B', 'C', 'D')),"
        " ratio numeric(6, 3) CHECK (round(ratio, 1) >= 0), name text CHECK (length(btrim(name)) > 0),"
        " meta jsonb CHECK (jsonb_typeof(meta) = 'object'), cfu_x2 int GENERATED ALWAYS AS (cfu * 2) STORED,"
        " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    owner_conn.execute("CREATE UNIQUE INDEX t_code ON public.t (upper(code)) WHERE NOT is_deleted")
    register(owner_conn, "public.t")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (code, cfu, grade, ratio, name, meta)"
                         " VALUES ('AB-0001', 3, 'B', 0.125, 'Plate', '{\"a\": 1}')")
    assert problems(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-REC-005", "CORE-SYS-008")
@pytest.mark.parametrize("ddl", [
    "CREATE TABLE public.kid (extra text) INHERITS (public.em_result)",
    "CREATE TABLE public.p (id uuid NOT NULL, location text NOT NULL, cfu int NOT NULL, version int NOT NULL,"
    " is_deleted boolean NOT NULL) PARTITION BY LIST (location);"
    " ALTER TABLE public.p ATTACH PARTITION public.em_result FOR VALUES IN ('Room 1')",
    "CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\"; ALTER EXTENSION \"uuid-ossp\" ADD TABLE public.em_result",
])
def test_commands_naming_another_object_cannot_pull_a_regulated_table_in(owner_conn, ddl):
    for attributed in (False, True):
        with pytest.raises(psycopg.Error, match="inheritance or partitioning or belong to an extension"):
            if attributed:
                owner_ddl(owner_conn, ddl)
            else:
                with owner_conn.transaction():
                    owner_conn.execute(ddl)


@pytest.mark.req("CORE-REC-005", "CORE-SYS-010")
def test_rows_of_a_child_table_cannot_be_signed(app_conn, owner_conn):
    superuser_attack(owner_conn, "CREATE TABLE public.kid () INHERITS (public.em_result);"
                                 " INSERT INTO public.kid (id, location, cfu) VALUES"
                                 " ('00000000-0000-0000-0000-000000000001', 'R', 1)")
    with pytest.raises(Exception, match="not found"):
        sign_record(app_conn, reviewer(), TABLE, "00000000-0000-0000-0000-000000000001", 1, "REVIEWED")
    assert any("inheritance" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-008", "CORE-AUD-011")
@pytest.mark.parametrize("column, value, ddl", [
    ("ratio numeric(6,3)", "0.125", "ALTER COLUMN ratio TYPE numeric(8,4)"),
    ("ratio numeric", "0.125", "ALTER COLUMN ratio TYPE numeric(10,4)"),
    ("taken_at timestamp", "'2026-01-01 10:00'", "ALTER COLUMN taken_at TYPE timestamptz"),
    ("code text", "'ab'", "ALTER COLUMN code TYPE text USING upper(code)"),
])
def test_schema_changes_that_alter_recorded_values_are_refused(app_conn, owner_conn, column, value, ddl):
    owner_conn.execute(f"CREATE TABLE public.t (id int PRIMARY KEY, {column}, version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    register(owner_conn, "public.t")
    name = column.split()[0]
    with audited_transaction(app_conn, TECH):
        app_conn.execute(f"INSERT INTO public.t (id, {name}) VALUES (1, {value})")
    with pytest.raises(psycopg.Error) as caught:
        owner_ddl(owner_conn, f"ALTER TABLE public.t {ddl}")
    assert caught.value.sqlstate == "P1307"
    assert problems(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-SYS-008", "CORE-AUD-011")
def test_value_preserving_type_changes_are_still_allowed(app_conn, owner_conn):
    owner_conn.execute("CREATE TABLE public.t (id int PRIMARY KEY, n int, s varchar(5), version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    register(owner_conn, "public.t")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id, n, s) VALUES (1, 7, 'abc')")
    with audited_transaction(owner_conn, DBA, reason="CC-53: widen columns"):
        owner_conn.execute("ALTER TABLE public.t ALTER COLUMN n TYPE bigint, ALTER COLUMN s TYPE varchar(20)")
        assert rebaseline_table(owner_conn, "public.t") == 0
    assert problems(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-REC-005")
def test_statistics_on_expressions_are_refused_and_statistics_are_change_controlled(owner_conn):
    owner_conn.execute("CREATE FUNCTION public.f(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1'")
    with pytest.raises(psycopg.Error, match="statistics object on expressions|not built in"):
        owner_ddl(owner_conn, "CREATE STATISTICS public.s1 ON (public.f(cfu)), location FROM public.em_result")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("CREATE STATISTICS public.s2 (ndistinct) ON cfu, location FROM public.em_result")
    owner_ddl(owner_conn, "CREATE STATISTICS public.s2 (ndistinct) ON cfu, location FROM public.em_result")


@pytest.mark.req("CORE-SYS-008")
def test_sequence_options_of_a_regulated_table_are_change_controlled(owner_conn):
    owner_conn.execute("CREATE TABLE public.t (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
                       " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    register(owner_conn, "public.t")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("ALTER TABLE public.t ALTER COLUMN id SET INCREMENT BY 100")
    seq = owner_conn.execute("SELECT pg_get_serial_sequence('public.t', 'id')").fetchone()[0]
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute(f"ALTER SEQUENCE {seq} RESTART WITH 1000")


@pytest.mark.req("CORE-REC-005", "CORE-SYS-010")
def test_an_invalid_index_left_on_a_regulated_table_is_reported(app_conn, owner_conn):
    owner_ddl(owner_conn, "CREATE INDEX em_loc_idx ON public.em_result (location)")
    catalog_edit(owner_conn, "UPDATE pg_catalog.pg_index SET indisvalid = false"
                             " WHERE indexrelid = 'public.em_loc_idx'::regclass")
    assert any("index public.em_loc_idx is not valid" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-008")
@pytest.mark.parametrize("sql", [
    "-- reminder: never use CREATE INDEX CONCURRENTLY here\nCREATE INDEX em_c1 ON public.em_result (cfu)",
    'CREATE INDEX "concurrently" ON public.em_result (cfu)',
    "CREATE INDEX em_c3 ON public.em_result (cfu) WHERE location <> 'concurrently'",
    "/* CONCURRENTLY /* nested */ */ CREATE INDEX em_c4 ON public.em_result (cfu)",
])
def test_the_word_concurrently_outside_the_command_does_not_refuse_an_index(app_conn, owner_conn, sql):
    owner_ddl(owner_conn, sql)
    assert problems(app_conn) == []


@pytest.mark.req("CORE-SYS-008")
@pytest.mark.parametrize("sql", [
    "CREATE INDEX /* hidden */ CONCURRENTLY em_c ON public.em_result (cfu)",
    "create unique index\nconcurrently em_c ON public.em_result (id)",
    "DROP INDEX CONCURRENTLY IF EXISTS public.no_such_index",
])
def test_concurrently_is_still_refused_however_it_is_written(owner_conn, sql):
    with pytest.raises(psycopg.Error) as caught:
        owner_conn.execute(sql)
    assert caught.value.sqlstate == "P1305"


@pytest.mark.req("CORE-REC-005", "CORE-AUD-011")
def test_jsonb_columns_may_not_hold_the_json_literal_null(app_conn, owner_conn):
    owner_conn.execute("CREATE TABLE public.t (id int PRIMARY KEY, meta jsonb, version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    register(owner_conn, "public.t")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id, meta) VALUES (1, NULL), (2, '{\"a\": null}')")
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(app_conn, TECH, reason="Set the JSON literal null"):
            app_conn.execute("UPDATE public.t SET meta = 'null'::jsonb WHERE id = 1")
    assert caught.value.sqlstate == "P1111"
    assert verify_records(app_conn) == []


@pytest.mark.req("CORE-REC-004", "CORE-SYS-008")
def test_regulated_tables_cannot_be_dropped(owner_conn):
    for ddl in ("DROP TABLE public.em_result", "DROP SCHEMA public CASCADE"):
        with pytest.raises(psycopg.Error, match="cannot be dropped; its records must be retained"):
            owner_ddl(owner_conn, ddl, reason="CC-54: retire the table")


# ---------------------------------------------------------------------------
# Verification and concurrency (CORE-AUD-011, CORE-SYS-009)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-010")
@pytest.mark.parametrize("ddl_pair", [
    ("ALTER INDEX public.em_loc_idx RENAME TO em_loc_idx2", "ALTER INDEX public.em_loc_idx2 RENAME TO em_loc_idx"),
    ("ALTER INDEX public.em_loc_idx SET (fillfactor = 70)", "ALTER INDEX public.em_loc_idx SET (fillfactor = 90)"),
])
def test_index_changes_with_weak_locks_raise_no_false_alarms(database, app_conn, owner_conn, ddl_pair):
    owner_ddl(owner_conn, "CREATE INDEX em_loc_idx ON public.em_result (location)")
    stop = threading.Event()

    def churn():
        with psycopg.connect(_dsn_with(dbname=database), autocommit=True) as conn:
            conn.execute("SET lock_timeout = '5s'")
            i = 0
            while not stop.is_set():
                owner_ddl(conn, ddl_pair[i % 2], reason="CC-55: approved index change")
                i += 1

    thread = threading.Thread(target=churn)
    thread.start()
    alarms, runs = 0, 0
    deadline = time.monotonic() + 2.5
    try:
        while time.monotonic() < deadline:
            alarms += len(problems(app_conn))
            runs += 1
    finally:
        stop.set()
        thread.join(10)
    assert runs > 5 and alarms == 0


@pytest.mark.req("CORE-AUD-011", "CORE-SYS-003")
def test_verification_survives_a_table_dropped_behind_the_controls(app_conn, owner_conn):
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    register(owner_conn, "public.t")
    oid = owner_conn.execute("SELECT 'public.t'::regclass::oid").fetchone()[0]
    superuser_attack(owner_conn, "DROP TABLE public.t")
    assert app_conn.execute("SELECT * FROM part11.verify_controls_table(%s)", (oid,)).fetchall() == []
    assert app_conn.execute("SELECT * FROM part11.verify_records_table(%s)", (oid,)).fetchall() == []
    assert any("no longer exists" in p for p in problems(app_conn))
    assert verify_records(app_conn) == []


def _wait_for_lock(conn, application_name, timeout=8.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if conn.execute("SELECT count(*) FROM pg_stat_activity WHERE application_name = %s"
                        " AND wait_event_type = 'Lock'", (application_name,)).fetchone()[0]:
            return True
        time.sleep(0.02)
    return False


@pytest.mark.req("CORE-AUD-011", "CORE-SYS-003", "CORE-SYS-009")
@pytest.mark.parametrize("how", ["records", "controls", "records_sql", "controls_sql", "cli"])
def test_verification_survives_a_table_dropped_while_it_waits(database, app_conn, owner_conn, capsys, how):
    from part11core.__main__ import main

    owner_conn.execute(f"CREATE TABLE public.zz_dropped {TABLE_DDL}")
    register(owner_conn, "public.zz_dropped")
    new_record(app_conn)
    name = f"p11-verify-{how}"
    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD, application_name=name)
    result = {}

    def run():
        try:
            if how == "cli":
                result["value"] = main(["verify", "--dsn", dsn])
                return
            with psycopg.connect(dsn, autocommit=not how.endswith("_sql")) as conn:
                if how == "records":
                    result["value"] = verify_records(conn)
                elif how == "controls":
                    result["value"] = [p.problem for p in verify_controls(conn)]
                else:
                    fn = "verify_records" if how == "records_sql" else "verify_controls"
                    result["value"] = conn.execute(f"SELECT * FROM part11.{fn}()").fetchall()
        except Exception as exc:  # recorded and asserted below
            result["error"] = exc

    with psycopg.connect(_dsn_with(dbname=database)) as holder:
        holder.execute("LOCK TABLE public.em_result IN ACCESS EXCLUSIVE MODE")
        thread = threading.Thread(target=run)
        thread.start()
        assert _wait_for_lock(owner_conn, name)
        superuser_attack(owner_conn, "DROP TABLE public.zz_dropped")
    thread.join(30)
    assert "error" not in result, result
    if how == "cli":
        assert result["value"] == 1                        # a problem found, not "could not run"
        report = json.loads(capsys.readouterr().out)
        assert "no longer exists" in json.dumps(report["checks"]["controls"])
    elif how.startswith("records"):
        assert result["value"] == []
    else:
        assert any("no longer exists" in str(p) for p in result["value"]), result


@pytest.mark.req("CORE-AUD-006")
def test_audited_writers_crossing_two_records_queue_instead_of_deadlocking(database, app_conn, owner_conn):
    a, b = new_record(app_conn), new_record(app_conn)
    first_done, errors = threading.Event(), []
    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD, application_name="p11-second")

    def second():
        try:
            with psycopg.connect(dsn, autocommit=True) as conn:
                with audited_transaction(conn, TECH, reason="Cross-correction, second writer"):
                    conn.execute("UPDATE em_result SET cfu = cfu + 1 WHERE id = %s", (b,))
                    conn.execute("UPDATE em_result SET cfu = cfu + 1 WHERE id = %s", (a,))
        except Exception as exc:  # recorded and asserted below
            errors.append(exc)

    with audited_transaction(app_conn, TECH, reason="Cross-correction, first writer"):
        app_conn.execute("UPDATE em_result SET cfu = cfu + 10 WHERE id = %s", (a,))
        thread = threading.Thread(target=second)
        thread.start()
        assert _wait_for_lock(owner_conn, "p11-second")    # queued for the audit-trail lock
        assert owner_conn.execute(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity s USING (pid)"
            " WHERE s.application_name = 'p11-second' AND l.granted"
            " AND l.relation = 'public.em_result'::regclass"
        ).fetchone()[0] == 0                              # it has not touched the records yet
        app_conn.execute("UPDATE em_result SET cfu = cfu + 10 WHERE id = %s", (b,))
    first_done.set()
    thread.join(30)
    assert errors == []
    assert app_conn.execute("SELECT array_agg(cfu ORDER BY cfu) FROM em_result WHERE id IN (%s, %s)",
                            (a, b)).fetchone()[0] == [14, 14]
    assert verify_chain_independently(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-AUD-006", "CORE-SIG-002")
def test_a_signature_waiting_on_a_writer_holds_no_record_lock(database, app_conn, owner_conn):
    """sign_record takes the audit-trail lock before it locks the record, even when called
    directly in SQL, so a signer cannot deadlock with a writer that holds the audit-trail lock."""
    x, y = new_record(app_conn), new_record(app_conn)
    result = {}
    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD, application_name="p11-signer")
    auth_time = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=5)

    def sign():
        try:
            with psycopg.connect(dsn) as conn:       # attribution set directly, as a raw SQL client would
                conn.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                             " set_config('part11.txid', txid_current()::text, true)",
                             (REVIEWER_OID, "Electronic signature: REVIEWED"))
                conn.execute("SELECT part11.sign_record(%s::regclass, %s, 1, 'REVIEWED', 'Rae Viewer',"
                             " 'rviewer', %s)", (TABLE, y, auth_time))
                conn.commit()
        except psycopg.Error as exc:
            result["sqlstate"] = exc.sqlstate

    with audited_transaction(app_conn, TECH, reason="Plate re-read, two plates"):
        app_conn.execute("UPDATE em_result SET cfu = 7 WHERE id = %s", (x,))
        thread = threading.Thread(target=sign)
        thread.start()
        assert _wait_for_lock(owner_conn, "p11-signer")
        app_conn.execute("UPDATE em_result SET cfu = 8 WHERE id = %s", (y,))   # no deadlock
    thread.join(30)
    assert result == {"sqlstate": "P1207"}             # the record changed while it waited
    assert verify_chain_independently(app_conn) == []


@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("level", ["REPEATABLE READ", "SERIALIZABLE"])
def test_registration_runs_only_in_read_committed(owner_conn, level):
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    with pytest.raises(psycopg.Error) as caught:
        with owner_conn.transaction():
            owner_conn.execute(f"SET TRANSACTION ISOLATION LEVEL {level}")
            owner_conn.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                               " set_config('part11.txid', txid_current()::text, true)", (DBA, "CC-56: register"))
            owner_conn.execute("SELECT part11.register_table('public.t')")
    assert caught.value.sqlstate == "P1306"


@pytest.mark.req("CORE-AUD-002")
@pytest.mark.parametrize("autocommit, statements", [
    (False, ["ROLLBACK", "SELECT 1"]),
    (True, ["ROLLBACK AND CHAIN"]),
    (True, ["COMMIT AND CHAIN"]),
    (False, ["ROLLBACK AND CHAIN"]),
])
def test_transaction_control_inside_an_audited_block_is_always_reported(database, autocommit, statements):
    with psycopg.connect(app_dsn(database), autocommit=autocommit) as conn:
        rid = new_record(conn) if autocommit else None
        with pytest.raises(AuditContextError, match="ended inside the block"):
            with audited_transaction(conn, TECH, reason="Plate re-read"):
                conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))
                for statement in statements:
                    conn.execute(statement)


@pytest.mark.req("CORE-AUD-006")
@pytest.mark.parametrize("hint", ["(0,70000)", "(4294967296,1)", "(99999999999,1)"])
def test_an_out_of_range_chain_hint_falls_back(app_conn, hint):
    with audited_transaction(app_conn, TECH):
        app_conn.execute("SELECT set_config('part11.chain_tid', %s, true)", (hint,))
        app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('R', 1)")
    assert verify_chain_independently(app_conn) == []


@pytest.mark.req("CORE-SYS-004")
@pytest.mark.parametrize("error", [psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled,
                                   psycopg.errors.DeadlockDetected, psycopg.errors.SerializationFailure])
def test_lock_and_statement_timeouts_become_503(database, error):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    part11 = Part11(validator=validator(), dsn=app_dsn(database))
    with pytest.raises(HTTPException) as caught:
        with part11.audited(principal(REVIEWER_OID, ["EM.Reviewer"]), reason="Plate re-read"):
            raise error("simulated")
    assert caught.value.status_code == 503


@pytest.mark.req("CORE-SYS-004")
def test_control_refusals_and_invalid_reasons_are_clean_http_answers(database, app_conn):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    rid = new_record(app_conn)
    part11 = Part11(validator=validator(), dsn=app_dsn(database))
    user = principal(REVIEWER_OID, ["EM.Reviewer"])
    with pytest.raises(HTTPException) as caught:
        with part11.audited(user) as conn:               # no reason: refused by the database
            conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))
    assert caught.value.status_code == 409 and "reason for change is required" in caught.value.detail
    with pytest.raises(HTTPException) as caught:
        with part11.audited(user, reason="x\u202e"):
            pass
    assert caught.value.status_code == 422


@pytest.mark.req("CORE-SYS-004")
def test_signing_conflicts_become_503(database, app_conn, monkeypatch):
    from fastapi import HTTPException

    from part11core import api
    from part11core.errors import RetryableError
    from tests.test_identity import validator

    def conflicted(*args, **kwargs):
        raise RetryableError("the signature conflicted with a concurrent change; retry")

    monkeypatch.setattr(api, "sign_record", conflicted)
    part11 = api.Part11(validator=validator(), dsn=app_dsn(database))
    with pytest.raises(HTTPException) as caught:
        part11.sign(principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, new_record(app_conn), 1, "REVIEWED")
    assert caught.value.status_code == 503 and caught.value.headers["Retry-After"] == "1"


@pytest.mark.req("CORE-SYS-009")
def test_cli_exits_2_instead_of_hanging_on_a_held_lock(database, app_conn, capsys):
    from part11core.__main__ import main

    with psycopg.connect(app_dsn(database)) as holder:
        holder.execute("LOCK TABLE public.em_result IN ACCESS EXCLUSIVE MODE")
        start = time.monotonic()
        status = main(["verify", "--dsn", app_dsn(database), "--lock-timeout", "1s"])
        assert status == 2 and time.monotonic() - start < 30
    assert "lock" in capsys.readouterr().out.lower()


@pytest.mark.req("CORE-SYS-009")
def test_cli_verifies_where_the_database_default_isolation_is_serializable(database, app_conn, owner_conn, capsys):
    from part11core.__main__ import main

    new_record(app_conn)
    owner_conn.execute(f'ALTER DATABASE "{database}" SET default_transaction_isolation = serializable')
    assert main(["verify", "--dsn", app_dsn(database)]) == 0
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Owner guards and migrations (CORE-SYS-001, CORE-AUD-005)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-005")
@pytest.mark.parametrize("sql", [
    "UPDATE part11.chain_state SET last_id = last_id",
    "DELETE FROM part11.chain_state",
    "INSERT INTO part11.schema_migration (name, sha256) VALUES ('999_fake.sql', 'x')",
])
def test_the_owner_cannot_change_chain_state_or_the_ledger_without_attribution(owner_conn, sql):
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute(sql)


@pytest.mark.req("CORE-SYS-001")
def test_the_migration_ledger_is_checked_against_the_shipped_migrations(app_conn, owner_conn):
    assert verify_migration_ledger(app_conn) == []
    bypass_controls(owner_conn, ["part11.schema_migration"],
                    "INSERT INTO part11.schema_migration (name, sha256) VALUES ('999_fake.sql', 'x')")
    assert [(p.migration, p.problem) for p in verify_migration_ledger(app_conn)] == [
        ("999_fake.sql", "ledger records a migration this version does not ship")]


@pytest.mark.req("CORE-SYS-001")
def test_databases_installed_before_0_7_0_are_refused(app_login_role):
    name = f"part11_old_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "007"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)                  # a 0.6.0 installation
        finally:
            db._migration_files = original
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            with pytest.raises(MigrationIntegrityError, match="before 0.7.0"):
                apply_migrations(owner)
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.mark.req("CORE-SYS-001", "CORE-REC-005")
def test_upgraded_tables_that_break_the_new_rules_can_be_remediated(app_login_role):
    """A 0.7.0 table with a floating-point column: reported after the upgrade, still open to
    attributed changes that add no new problems, and cleared by the documented remediation."""
    name = f"part11_legacy_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "008"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)
        finally:
            db._migration_files = original
        with legacy_schema(), psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            owner.execute("CREATE TABLE public.t (id int PRIMARY KEY, ratio double precision,"
                          " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
            register(owner, "public.t")
        with legacy_schema(), psycopg.connect(app_dsn(name), autocommit=True) as app:
            with audited_transaction(app, TECH):
                app.execute("INSERT INTO public.t (id, ratio) VALUES (1, 0.1 + 0.2)")
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            apply_migrations(owner)
        with psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner, \
                psycopg.connect(app_dsn(name), autocommit=True) as app:
            assert any("ratio has type double precision" in p for p in problems(app))
            owner_ddl(owner, "CREATE INDEX t_ratio ON public.t (id)", reason="CC-57: unrelated index")
            with pytest.raises(psycopg.Error, match="would break the rules"):
                owner_ddl(owner, "ALTER TABLE public.t ADD COLUMN extra real", reason="CC-58: new problem")
            # Remediation (README, upgrade notes): add a numeric column, copy each value with
            # an audited update, drop the old column, rebaseline
            with audited_transaction(owner, DBA, reason="CC-59: add numeric ratio"):
                owner.execute("ALTER TABLE public.t ADD COLUMN ratio_n numeric")
                rebaseline_table(owner, "public.t")
            with audited_transaction(app, TECH, reason="CC-59: copy ratio to numeric"):
                app.execute("UPDATE public.t SET ratio_n = ratio::text::numeric")
            with audited_transaction(owner, DBA, reason="CC-59: drop floating-point ratio"):
                owner.execute("ALTER TABLE public.t DROP COLUMN ratio")
                rebaseline_table(owner, "public.t")
            assert problems(app) == [] and verify_records(app) == []
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.mark.req("CORE-SYS-003", "CORE-SYS-009")
def test_the_read_only_verification_role_verifies_cleanly(database, app_conn, owner_conn, capsys):
    from part11core.__main__ import main

    new_record(app_conn)
    role = "part11_test_verifier"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f"DROP ROLE IF EXISTS {role}")
        admin.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'verify-only' IN ROLE part11_verify")
    try:
        dsn = _dsn_with(dbname=database, user=role, password="verify-only")
        assert main(["verify", "--dsn", dsn]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["ok"] is True
        with psycopg.connect(dsn, autocommit=True) as verifier:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                verifier.execute("UPDATE em_result SET cfu = 1")
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f"REASSIGN OWNED BY {role} TO postgres")
            admin.execute(f"DROP OWNED BY {role}")
            admin.execute(f"DROP ROLE {role}")


@pytest.mark.req("CORE-REC-005")
def test_registration_handles_role_names_that_need_quoting(app_conn, owner_conn):
    role = '"Part11 Odd Role"'
    owner_conn.execute(f"DROP ROLE IF EXISTS {role}")
    owner_conn.execute(f"CREATE ROLE {role} NOLOGIN")
    try:
        owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
        owner_conn.execute(f"GRANT SELECT ON public.t TO {role}")
        owner_conn.execute(f"GRANT UPDATE (cfu) ON public.t TO {role}")
        register(owner_conn, "public.t")
        assert problems(app_conn) == []
    finally:
        owner_conn.execute(f"DROP OWNED BY {role}")
        owner_conn.execute(f"DROP ROLE {role}")


# ---------------------------------------------------------------------------
# Session settings (CORE-SIG-011, CORE-SYS-008)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-011")
def test_review_and_verification_work_in_any_date_style(database, app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    with psycopg.connect(app_dsn(database), autocommit=True) as conn:
        conn.execute("SET DateStyle = 'SQL, DMY'; SET IntervalStyle = 'sql_standard'; SET TimeZone = 'Asia/Kolkata'")
        assert record_signatures(conn, TABLE, rid)[0].verified
        assert [e.action for e in record_history(conn, TABLE, rid)] == ["INSERT", "SIGN"]
        assert verify_chain_independently(conn) == [] and verify_records(conn) == []


@pytest.mark.req("CORE-SYS-002", "CORE-SYS-008", "CORE-REC-005")
def test_session_string_settings_cannot_switch_off_the_rules(app_conn, owner_conn):
    owner_conn.execute("SET standard_conforming_strings = off")
    with pytest.raises(psycopg.Error) as caught:
        owner_conn.execute("CREATE INDEX CONCURRENTLY em_cc ON public.em_result (cfu)")
    assert caught.value.sqlstate == "P1305"
    with pytest.raises(psycopg.Error, match="not on the allowlist"):
        owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD CONSTRAINT x"
                              " CHECK (query_to_xml('SELECT 1', false, false, '') IS NOT NULL)")
    owner_conn.execute("SET standard_conforming_strings = on")
    assert "core function does not pin standard_conforming_strings" not in problems(app_conn)


@pytest.mark.req("CORE-AUD-003", "CORE-SIG-012")
@pytest.mark.parametrize("text, safe", [
    ("soft­hyphen", False), ("hangulㅤfiller", False), ("tag\U000e0041char", False),
    ("cgj͏joiner", False), ("न्‍य", True),   # Devanagari with ZWJ
    ("❤️", True), ("\U0001f469‍\U0001f52c", True),    # emoji with VS16 and ZWJ
])
def test_invisible_characters_follow_the_documented_list(app_conn, text, safe):
    assert is_safe_text(text) is safe
    assert app_conn.execute("SELECT part11.is_safe_text(%s)", (text,)).fetchone()[0] is safe


# ---------------------------------------------------------------------------
# Requirement wording the round-5 review found without a test
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-REC-003")
def test_a_record_id_cannot_be_changed(app_conn):
    rid = new_record(app_conn)
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(app_conn, TECH, reason="Change the ID"):
            app_conn.execute("UPDATE em_result SET id = gen_random_uuid() WHERE id = %s", (rid,))
    assert caught.value.sqlstate == "P1106"


@pytest.mark.req("CORE-SYS-007")
def test_an_unencrypted_network_connection_is_refused_after_connecting():
    from types import SimpleNamespace

    from part11core.api import assert_connection_secure

    closed = []

    def fake(host, hostaddr, ssl):
        return SimpleNamespace(info=SimpleNamespace(host=host, hostaddr=hostaddr),
                               pgconn=SimpleNamespace(ssl_in_use=ssl), close=lambda: closed.append(host))

    with pytest.raises(ValueError, match="not encrypted; TLS is required"):
        assert_connection_secure(fake("db.client.example", "10.0.0.5", False))
    assert closed == ["db.client.example"]                 # closed before anything is sent
    assert_connection_secure(fake("db.client.example", "10.0.0.5", True))
    assert_connection_secure(fake("/tmp", "", False))      # a local socket needs no TLS


@pytest.mark.req("CORE-SIG-003")
@pytest.mark.parametrize("offset, accepted", [(-355, True), (-366, False), (55, True), (66, False)])
def test_reauthentication_window_and_clock_allowance_boundaries(app_conn, offset, accepted):
    rid = new_record(app_conn)
    auth_time = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=offset)
    sql = "SELECT part11.sign_record(%s::regclass, %s, 1, 'REVIEWED', 'Rae Viewer', 'rviewer', %s)"
    try:
        with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature: REVIEWED"):
            app_conn.execute(sql, (TABLE, rid, auth_time))
        outcome = True
    except psycopg.Error as exc:
        assert exc.sqlstate == "P1203"
        outcome = False
    assert outcome is accepted


@pytest.mark.req("CORE-AUD-008")
def test_registration_requires_a_reason(owner_conn):
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    with pytest.raises(psycopg.Error, match="reason for change is required"):
        with audited_transaction(owner_conn, DBA):
            owner_conn.execute("SELECT part11.register_table('public.t')")


@pytest.mark.req("CORE-AUD-008")
@pytest.mark.parametrize("value", ["0300", "300 ", "+300"])
def test_configuration_is_compared_as_exact_text(app_conn, owner_conn, value):
    bypass_controls(owner_conn, ["part11.setting"],
                    "UPDATE part11.setting SET value = %s WHERE key = 'signature_reauth_seconds'", (value,))
    assert any("signature_reauth_seconds differs" in p for p in problems(app_conn))


@pytest.mark.req("CORE-AUD-011")
def test_a_signature_without_an_audit_entry_is_reported(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    bypass_controls(owner_conn, ["part11.signature"],
                    "INSERT INTO part11.signature (table_name, record_id, record_version, content_hash,"
                    " signer_actor, signer_name, signer_username, meaning, signed_at, auth_time)"
                    " SELECT table_name, record_id, record_version, content_hash, 'someone-else', 'Someone',"
                    " 'someone', 'APPROVED', signed_at, auth_time - interval '1 second' FROM part11.signature")
    assert any(p.problem == "signature has no matching audit entry" for p in verify_records(app_conn))


@pytest.mark.req("CORE-SYS-008")
def test_change_control_fires_in_replication_mode(owner_conn):
    owner_conn.execute("SET session_replication_role = replica")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("ALTER TABLE public.em_result ADD COLUMN note text")


@pytest.mark.req("CORE-SIG-005")
def test_a_signature_moved_to_another_version_is_detected(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    with audited_transaction(app_conn, TECH, reason="Plate re-read"):
        app_conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))
    bypass_controls(owner_conn, ["part11.signature"], "UPDATE part11.signature SET record_version = 2")
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert sig.verified is False and sig.applies_to_current is False
    assert verify_records(app_conn) != []


@pytest.mark.req("CORE-AUD-012")
def test_independent_verification_streams_through_a_server_side_cursor(app_conn, monkeypatch):
    for _ in range(3):
        new_record(app_conn)
    opened = []
    original = psycopg.Connection.cursor

    def recording(self, *args, **kwargs):
        opened.append(kwargs)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(psycopg.Connection, "cursor", recording)
    assert verify_chain_independently(app_conn) == []
    assert any(k.get("name") and k.get("binary") for k in opened), opened


@pytest.mark.req("CORE-AUD-002")
def test_audited_transactions_are_abandoned_after_30_idle_seconds(app_conn):
    with audited_transaction(app_conn, TECH):
        assert app_conn.execute("SHOW idle_in_transaction_session_timeout").fetchone()[0] == "30s"


# ---------------------------------------------------------------------------
# Trace evidence (README, "Running the tests")
# ---------------------------------------------------------------------------
def test_a_partial_run_is_visible_in_the_trace(tmp_path):
    out = tmp_path / "trace.csv"
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                    "tests/test_identity.py::test_valid_token_yields_principal_with_stable_actor", f"--trace-out={out}"],
                   cwd=REPO, capture_output=True, text=True, timeout=120, check=False)
    rows = out.read_text(encoding="utf-8").splitlines()
    header = dict(line.split(",", 1) for line in rows if line.startswith("# "))
    assert header["# tests_run"] == "1" and header["# exit_status"] == "0"
    assert "tests/test_identity.py::test_valid_token_yields_principal_with_stable_actor" in header["# pytest_args"]
    assert header["# part11core_imported_from"].endswith("part11core")
    assert sum(1 for line in rows if line.endswith(",(no test run),not run")) > 40


def test_every_refusal_code_is_named_and_documented():
    import re

    from part11core import errors

    raised = set()
    for path in (REPO / "src" / "part11core" / "migrations").glob("*.sql"):
        raised |= set(re.findall(r"ERRCODE = '(P1\d{3})'", path.read_text(encoding="utf-8")))
    named = {v for k, v in vars(errors).items() if k.isupper() and isinstance(v, str) and v.startswith("P1")}
    documented = set(re.findall(r"^\| (P1\d{3}) \|", (REPO / "README.md").read_text(encoding="utf-8"), re.M))
    assert raised and raised <= named, sorted(raised - named)
    assert named == documented, (sorted(named - documented), sorted(documented - named))


@pytest.mark.req("CORE-SYS-011")
def test_a_missing_verification_role_is_a_deployment_warning(app_conn):
    from part11core.review import verify_deployment

    assert "part11_verify" not in [w.item for w in verify_deployment(app_conn)]
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute("ALTER ROLE part11_verify RENAME TO part11_verify_away")
        try:
            warnings = verify_deployment(app_conn)
        finally:
            admin.execute("ALTER ROLE part11_verify_away RENAME TO part11_verify")
    assert any(w.item == "part11_verify" and "does not exist" in w.warning for w in warnings)


@pytest.mark.req("CORE-SYS-002", "CORE-SYS-003")
def test_a_core_function_that_stops_pinning_string_parsing_is_reported(app_conn, owner_conn):
    assert problems(app_conn) == []
    owner_ddl(owner_conn, "ALTER FUNCTION part11.is_safe_text(text, boolean) RESET standard_conforming_strings")
    found = [(p.object_name, p.problem) for p in verify_controls(app_conn)]
    assert any(name.startswith("is_safe_text(") and problem == "core function does not pin standard_conforming_strings"
               for name, problem in found), found


@pytest.mark.req("CORE-SYS-003")
def test_verification_role_grants_can_be_applied_after_installation(app_conn, owner_conn):
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute("ALTER ROLE part11_verify RENAME TO part11_verify_away")
        try:
            with pytest.raises(psycopg.Error, match="part11_verify does not exist"):
                owner_conn.execute("SELECT part11.grant_verification_role()")
        finally:
            admin.execute("ALTER ROLE part11_verify_away RENAME TO part11_verify")
    owner_conn.execute("REVOKE EXECUTE ON FUNCTION part11.verify_controls_table(oid) FROM part11_verify")
    assert not owner_conn.execute("SELECT has_function_privilege('part11_verify',"
                                  " 'part11.verify_controls_table(oid)', 'EXECUTE')").fetchone()[0]
    owner_conn.execute("SELECT part11.grant_verification_role()")
    assert owner_conn.execute("SELECT has_function_privilege('part11_verify',"
                              " 'part11.verify_controls_table(oid)', 'EXECUTE')").fetchone()[0]
    assert problems(app_conn) == []


@pytest.mark.req("CORE-SYS-001")
def test_migrations_refuse_an_unsupported_postgresql_major_version(owner_conn, monkeypatch):
    monkeypatch.setattr(db, "SUPPORTED_POSTGRES_MAJOR", 15)
    with pytest.raises(MigrationIntegrityError, match="PostgreSQL 15 is required"):
        apply_migrations(owner_conn)


@pytest.mark.req("CORE-AUD-008")
@pytest.mark.parametrize("sql, sqlstate", [
    ("INSERT INTO part11.signature_meaning (code, display) VALUES ('not upper case', 'Bad')", "23514"),
    ("INSERT INTO part11.signature_exclusion (meaning, excluded_meaning) VALUES ('REVIEWED', 'NO_SUCH')", "23503"),
])
def test_invalid_configuration_values_are_refused_by_constraints(owner_conn, sql, sqlstate):
    with pytest.raises(psycopg.Error) as caught:
        with audited_transaction(owner_conn, DBA, reason="CC-60: configuration change"):
            owner_conn.execute(sql)
    assert caught.value.sqlstate == sqlstate


@pytest.mark.req("CORE-SYS-001", "CORE-SYS-008")
def test_an_upgraded_float_column_converts_in_place_when_every_value_reads_the_same(app_login_role):
    name = f"part11_legacy_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        original = db._migration_files
        db._migration_files = lambda: [m for m in original() if m[0] < "008"]
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)
        finally:
            db._migration_files = original
        with legacy_schema(), psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            owner.execute("CREATE TABLE public.temps (id int PRIMARY KEY, temp_c double precision,"
                          " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
            register(owner, "public.temps")
        with legacy_schema(), psycopg.connect(app_dsn(name), autocommit=True) as app:
            with audited_transaction(app, TECH):
                app.execute("INSERT INTO public.temps (id, temp_c) VALUES (1, 21.5), (2, 0.30000000000000004)")
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            apply_migrations(owner)
        with psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner, \
                psycopg.connect(app_dsn(name), autocommit=True) as app:
            with pytest.raises(psycopg.Error) as caught:        # a cast that changes 0.30000000000000004
                owner_ddl(owner, "ALTER TABLE public.temps ALTER COLUMN temp_c TYPE numeric(4,1)")
            assert caught.value.sqlstate == "P1307"
            owner_ddl(owner, "ALTER TABLE public.temps ALTER COLUMN temp_c TYPE numeric USING temp_c::text::numeric",
                      reason="CC-61: convert temp_c to numeric")
            assert problems(app) == [] and verify_records(app) == []
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
