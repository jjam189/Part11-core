"""Regression tests for red-team round 4 against 0.7.0 (CHANGELOG 0.8.0, migration 008).

Each test reproduces a confirmed finding and asserts the fixed behaviour.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import psycopg
import pytest

from part11core import AuditContextError, SignatureRejected, audited_transaction
from part11core.db import UNSAFE_TEXT_PATTERN, is_safe_text
from part11core.integrity import verify_function_integrity
from part11core.review import rebaseline_table, record_history, verify_controls, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import (
    APP_PASSWORD,
    APP_ROLE,
    DBA,
    _dsn_with,
    bypass_controls,
    owner_ddl,
    superuser_attack,
)
from tests.test_signatures import REVIEWER_OID, TABLE, new_record, principal, reviewer

TECH = "lab.tech@client.example"
TABLE_DDL = "(id int PRIMARY KEY, cfu int NOT NULL, version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)"


def problems(conn):
    return [p.problem for p in verify_controls(conn)]


def register(owner_conn, table, reason="CC-40: register table"):
    owner_ddl(owner_conn, f"SELECT part11.register_table('{table}')", reason=reason)


def app_dsn(database):
    return _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)


def sqlstate_of(callable_, *args):
    try:
        callable_(*args)
    except psycopg.Error as exc:
        return exc.sqlstate
    return None


# ---------------------------------------------------------------------------
# Superuser detection (CORE-SYS-010, CORE-SYS-003)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-010")
def test_moving_the_registry_baseline_does_not_hide_a_dropped_check(app_conn, owner_conn):
    """The structural baseline comes only from the hash chain, so editing the registry's
    structure column after dropping a CHECK hides nothing."""
    with owner_conn.transaction():
        owner_conn.execute("ALTER EVENT TRIGGER part11_ddl_change_control DISABLE")
        owner_conn.execute("ALTER EVENT TRIGGER part11_ddl_drop_control DISABLE")
        owner_conn.execute("ALTER TABLE public.em_result DROP CONSTRAINT em_result_cfu_check")
        owner_conn.execute("ALTER TABLE part11.regulated_table DISABLE TRIGGER USER")
        owner_conn.execute("UPDATE part11.regulated_table SET structure = part11.table_structure(table_oid)")
        owner_conn.execute("ALTER TABLE part11.regulated_table ENABLE ALWAYS TRIGGER regulated_table_no_change")
        owner_conn.execute("ALTER TABLE part11.regulated_table ENABLE ALWAYS TRIGGER regulated_table_no_truncate")
        owner_conn.execute("ALTER EVENT TRIGGER part11_ddl_change_control ENABLE ALWAYS")
        owner_conn.execute("ALTER EVENT TRIGGER part11_ddl_drop_control ENABLE ALWAYS")
    assert any("table structure differs" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-003")
@pytest.mark.parametrize("grant, expected", [
    ("GRANT UPDATE (cfu) ON public.em_result TO PUBLIC", "PUBLIC holds UPDATE on a regulated table (column cfu)"),
    ("GRANT INSERT (location) ON public.em_result TO PUBLIC", "PUBLIC holds INSERT on a regulated table (column location)"),
    ("GRANT SELECT (cfu) ON public.em_result TO PUBLIC", "PUBLIC holds SELECT on a regulated table (column cfu)"),
    ("GRANT UPDATE (actor) ON part11.audit_log TO part11_app", "holds UPDATE on a core table (column actor)"),
])
def test_column_level_grants_are_reported(app_conn, owner_conn, grant, expected):
    owner_ddl(owner_conn, grant)
    assert any(expected in p for p in problems(app_conn)), problems(app_conn)


@pytest.mark.req("CORE-SYS-003")
@pytest.mark.parametrize("function", [
    "part11.write_audit(text, text, text, integer, jsonb, jsonb)",
    "part11.register_table(regclass)",
    "part11.rebaseline_table(regclass)",
    "part11.table_problems(oid)",
])
def test_execute_grants_to_the_application_role_are_reported(app_conn, owner_conn, function):
    owner_ddl(owner_conn, f"GRANT EXECUTE ON FUNCTION {function} TO part11_app")
    assert any("part11_app may execute a core function outside its allowlist" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-003")
def test_default_privileges_for_the_core_owner_are_reported(app_conn, owner_conn):
    owner_ddl(owner_conn, "ALTER DEFAULT PRIVILEGES IN SCHEMA part11 GRANT EXECUTE ON FUNCTIONS TO part11_app")
    assert "default privileges are set for the core schema owner" in problems(app_conn)


@pytest.mark.req("CORE-SYS-003")
def test_role_holding_the_application_role_with_excess_attributes_is_reported(app_conn, owner_conn):
    role = "part11_r4_probe_role"
    owner_conn.execute(f"DROP ROLE IF EXISTS {role}")
    owner_conn.execute(f"CREATE ROLE {role} NOLOGIN CREATEROLE")
    try:
        owner_conn.execute(f"GRANT part11_app TO {role}")
        assert any("holding part11_app" in p for p in problems(app_conn))
    finally:
        owner_conn.execute(f"DROP ROLE {role}")


@pytest.mark.req("CORE-SYS-003", "CORE-REC-006")
def test_deleting_the_registry_entry_of_an_empty_table_is_reported(app_conn, owner_conn):
    """A registered table with no records yet still has a chained registration, so removing
    it from the registry (and its triggers) is reported."""
    owner_conn.execute(f"CREATE TABLE public.fresh {TABLE_DDL}")
    register(owner_conn, "public.fresh")
    bypass_controls(owner_conn, ["part11.regulated_table", "public.fresh"],
                    "DELETE FROM part11.regulated_table WHERE table_name = 'public.fresh';"
                    " DROP TRIGGER part11_before_write ON public.fresh; DROP TRIGGER part11_after_write ON public.fresh")
    assert any("audited history but is no longer registered" in p for p in problems(app_conn))


@pytest.mark.req("CORE-SYS-003")
def test_registry_entry_without_a_chained_registration_is_reported(app_conn, owner_conn):
    owner_conn.execute(f"CREATE TABLE public.shadow {TABLE_DDL}")
    bypass_controls(owner_conn, ["part11.regulated_table"],
                    "UPDATE part11.regulated_table SET table_oid = 'public.shadow'::regclass"
                    " WHERE table_name = 'public.em_result'")
    assert "registry entry does not match any audited registration" in problems(app_conn)


# ---------------------------------------------------------------------------
# Regulated-table rules (CORE-REC-005, CORE-SYS-010)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("column", [
    "readings int[]", "meta json", "ratio double precision", "ratio real", "amount money",
    "at_time time", "blob bytea", "span interval", "grade public.grade", "cfu_d public.cfu_domain",
])
def test_types_outside_the_allowlist_cannot_be_registered(owner_conn, column):
    owner_conn.execute("CREATE TYPE public.grade AS ENUM ('A', 'B', 'C', 'D')")
    owner_conn.execute("CREATE DOMAIN public.cfu_domain AS integer CHECK (VALUE >= 0)")
    owner_conn.execute(f"CREATE TABLE public.t (id int PRIMARY KEY, {column}, version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    with pytest.raises(psycopg.Error, match="regulated tables allow only"):
        register(owner_conn, "public.t")


@pytest.mark.req("CORE-REC-005", "CORE-SYS-010")
@pytest.mark.parametrize("ddl, expected", [
    # A built-in that runs arbitrary SQL: no dependency is recorded for the function it calls
    ("ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (query_to_xml('SELECT ' || cfu, false, false, '') IS NOT NULL)",
     "query_to_xml, which is not on the allowlist"),
    # A volatile built-in that changes the session (here, the attribution)
    ("ALTER TABLE public.em_result ADD COLUMN note text DEFAULT set_config('part11.actor', 'someone', true)",
     "set_config, which is not on the allowlist"),
    # A custom operator: its function is not a direct dependency of the constraint
    ("CREATE FUNCTION public.ge(int, int) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT $1 >= $2';"
     " CREATE OPERATOR public.### (LEFTARG = int, RIGHTARG = int, FUNCTION = public.ge);"
     " ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (cfu OPERATOR(public.###) 0)",
     "operator that is not built in"),
    # A function a superuser created in pg_catalog is not built in
    ("CREATE FUNCTION pg_catalog.in_spec(int) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true';"
     " ALTER TABLE public.em_result ADD CONSTRAINT x CHECK (pg_catalog.in_spec(cfu))",
     "function that is not built in"),
    ("CREATE COLLATION public.c2 FROM \"C\"; ALTER TABLE public.em_result ADD COLUMN code text COLLATE public.c2",
     "collation that is not built in"),
    ("ALTER TABLE public.em_result ENABLE ROW LEVEL SECURITY", "row level security"),
])
def test_expressions_and_features_that_escape_review_are_refused_even_when_attributed(app_conn, owner_conn, ddl, expected):
    with pytest.raises(psycopg.Error, match=expected):
        owner_ddl(owner_conn, ddl)
    assert problems(app_conn) == []


@pytest.mark.req("CORE-REC-005")
def test_ordinary_defaults_and_generated_columns_are_accepted(app_conn, owner_conn):
    owner_conn.execute(
        "CREATE TABLE public.t (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
        " serial_no serial, taken_at timestamptz NOT NULL DEFAULT now(),"
        " logged_at timestamptz NOT NULL DEFAULT clock_timestamp(), ref uuid DEFAULT gen_random_uuid(),"
        " cfu int NOT NULL CHECK (cfu BETWEEN 0 AND 500), grade text CHECK (grade IN ('A', 'B', 'C', 'D')),"
        " cfu_x2 int GENERATED ALWAYS AS (cfu * 2) STORED, meta jsonb, ratio numeric(6, 3),"
        " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
    register(owner_conn, "public.t")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (cfu, grade, meta, ratio) VALUES (3, 'B', '{\"a\": 1}', 0.125)")
    assert problems(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-REC-005")
def test_partitioned_tables_cannot_be_registered(owner_conn):
    owner_conn.execute("CREATE TABLE public.p (id int PRIMARY KEY, version int NOT NULL, is_deleted boolean NOT NULL)"
                       " PARTITION BY RANGE (id)")
    with pytest.raises(psycopg.Error, match="ordinary, logged, non-temporary table"):
        register(owner_conn, "public.p")


@pytest.mark.req("CORE-REC-005", "CORE-AUD-011")
def test_a_table_holding_rows_cannot_be_registered(owner_conn):
    """Rows written before registration have no audit entry and could never be reconciled."""
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    owner_conn.execute("INSERT INTO public.t (id, cfu) VALUES (1, 1)")
    with pytest.raises(psycopg.Error, match="already holds rows"):
        register(owner_conn, "public.t")


@pytest.mark.req("CORE-REC-005")
def test_registration_locks_the_table_before_checking_it(database, owner_conn):
    """A concurrent change that commits while registration waits is checked, not missed."""
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    with psycopg.connect(_dsn_with(dbname=database)) as other:
        other.execute("SET lock_timeout = '10s'")
        other.execute("ALTER TABLE public.t DROP CONSTRAINT t_pkey")  # holds the lock, uncommitted
        result = {}

        def registration():
            with psycopg.connect(_dsn_with(dbname=database), autocommit=True) as conn:
                conn.execute("SET lock_timeout = '10s'")
                try:
                    register(conn, "public.t")
                    result["outcome"] = "registered"
                except psycopg.Error as exc:
                    result["outcome"] = exc.diag.message_primary

        thread = threading.Thread(target=registration)
        thread.start()
        time.sleep(0.5)
        other.commit()
        thread.join(15)
    assert "primary key" in result["outcome"], result


@pytest.mark.req("CORE-REC-005", "CORE-SIG-012")
def test_record_ids_must_be_signable_when_written(app_conn, owner_conn):
    owner_conn.execute("CREATE TABLE public.t (id text PRIMARY KEY, version int NOT NULL DEFAULT 1,"
                       " is_deleted boolean NOT NULL DEFAULT false)")
    register(owner_conn, "public.t")
    for bad in ("x" * 257, "", "line break", "rtl‮id"):
        with pytest.raises(psycopg.Error) as caught:
            with audited_transaction(app_conn, TECH):
                app_conn.execute("INSERT INTO public.t (id) VALUES (%s)", (bad,))
        assert caught.value.sqlstate == "P1109", bad
    longest = "x" * 256
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id) VALUES (%s)", (longest,))
    sign_record(app_conn, reviewer(), "public.t", longest, 1, "REVIEWED")
    assert record_signatures(app_conn, "public.t", longest)[0].verified


@pytest.mark.req("CORE-REC-005")
def test_writes_survive_an_approved_change_of_the_id_type_in_open_sessions(app_conn, owner_conn):
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    register(owner_conn, "public.t")
    with audited_transaction(app_conn, TECH):      # caches plans in this session
        app_conn.execute("INSERT INTO public.t (id, cfu) VALUES (1, 1)")
    with audited_transaction(app_conn, TECH, reason="Plate re-read"):
        app_conn.execute("UPDATE public.t SET cfu = 2 WHERE id = 1")
    with audited_transaction(owner_conn, DBA, reason="CC-41: widen the id column"):
        owner_conn.execute("ALTER TABLE public.t ALTER COLUMN id TYPE bigint")
        rebaseline_table(owner_conn, "public.t")
    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO public.t (id, cfu) VALUES (2, 1)")
    with audited_transaction(app_conn, TECH, reason="Plate re-read"):
        app_conn.execute("UPDATE public.t SET cfu = 3 WHERE id = 1")
    assert verify_records(app_conn) == [] and problems(app_conn) == []


# ---------------------------------------------------------------------------
# Names, configuration and change control (CORE-REC-006, CORE-AUD-008, CORE-SYS-008)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-REC-006", "CORE-SYS-003")
@pytest.mark.parametrize("schema, table", [
    ('"QC Lab"', '"Batch"'), ("public", '"order"'), ("public", '"EmResult"'), ('"lab.qc"', "batch"),
])
def test_quoted_names_raise_no_false_rename_alarm(app_conn, owner_conn, schema, table):
    if schema != "public":
        owner_conn.execute(f"CREATE SCHEMA {schema}")
        owner_conn.execute(f"GRANT USAGE ON SCHEMA {schema} TO part11_app")   # deployment step (README)
    owner_conn.execute(f"CREATE TABLE {schema}.{table} {TABLE_DDL}")
    register(owner_conn, f"{schema}.{table}")
    with audited_transaction(app_conn, TECH):
        app_conn.execute(f"INSERT INTO {schema}.{table} (id, cfu) VALUES (1, 1)")
    assert problems(app_conn) == [] and verify_records(app_conn) == []


@pytest.mark.req("CORE-AUD-008")
@pytest.mark.parametrize("seed, rename", [
    ("INSERT INTO part11.setting VALUES ('site_name', 'Plant 1')",
     "UPDATE part11.setting SET key = 'site_label' WHERE key = 'site_name'"),
    ("INSERT INTO part11.signature_meaning VALUES ('VERIFIED', 'Verified')",
     "UPDATE part11.signature_meaning SET code = 'CHECKED' WHERE code = 'VERIFIED'"),
    ("INSERT INTO part11.signature_meaning VALUES ('WITNESSED', 'Witnessed');"
     " INSERT INTO part11.signature_exclusion VALUES ('WITNESSED', 'APPROVED')",
     "UPDATE part11.signature_exclusion SET excluded_meaning = 'REVIEWED' WHERE meaning = 'WITNESSED'"),
])
def test_configuration_keys_cannot_be_renamed_in_place(app_conn, owner_conn, seed, rename):
    owner_ddl(owner_conn, seed, reason="CC-42: add configuration")
    with pytest.raises(psycopg.Error) as caught:
        owner_ddl(owner_conn, rename, reason="CC-43: rename a key")
    assert caught.value.sqlstate == "P1304"
    assert problems(app_conn) == []


@pytest.mark.req("CORE-AUD-008")
def test_delete_and_re_add_keeps_configuration_reconciled(app_conn, owner_conn):
    owner_ddl(owner_conn, "INSERT INTO part11.setting VALUES ('site_name', 'Plant 1')")
    owner_ddl(owner_conn, "DELETE FROM part11.setting WHERE key = 'site_name';"
                          " INSERT INTO part11.setting VALUES ('site_label', 'Plant 1')")
    owner_ddl(owner_conn, "UPDATE part11.setting SET value = 'Plant 2' WHERE key = 'site_label'")
    assert problems(app_conn) == []


@pytest.mark.req("CORE-SYS-008")
@pytest.mark.parametrize("ddl", [
    "CREATE INDEX CONCURRENTLY em_loc_idx2 ON public.em_result (location)",
    "DROP INDEX CONCURRENTLY public.em_loc_idx",
    "CREATE INDEX CONCURRENTLY other_idx ON public.other (v)",   # refused everywhere
])
def test_concurrent_index_operations_are_refused_before_they_start(app_conn, owner_conn, ddl):
    owner_conn.execute("CREATE TABLE public.other (v int)")
    owner_ddl(owner_conn, "CREATE INDEX em_loc_idx ON public.em_result (location)")
    with pytest.raises(psycopg.Error) as caught:
        owner_conn.execute(ddl)
    assert caught.value.sqlstate == "P1305"
    states = owner_conn.execute(
        "SELECT c.relname, i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid"
        " WHERE i.indrelid IN ('public.em_result'::regclass, 'public.other'::regclass) ORDER BY 1").fetchall()
    assert states == [("em_loc_idx", True), ("em_result_pkey", True)]
    assert problems(app_conn) == []


@pytest.mark.req("CORE-SYS-008")
def test_index_name_containing_on_cannot_be_dropped_without_attribution(app_conn, owner_conn):
    owner_ddl(owner_conn, 'CREATE INDEX "x ON y" ON public.em_result (location)')
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute('DROP INDEX public."x ON y"')
    owner_ddl(owner_conn, 'DROP INDEX public."x ON y"')
    assert problems(app_conn) == []


@pytest.mark.req("CORE-SYS-008")
def test_schema_holding_a_regulated_table_cannot_be_renamed(owner_conn):
    owner_conn.execute("CREATE SCHEMA lab")
    owner_conn.execute(f"CREATE TABLE lab.t {TABLE_DDL}")
    register(owner_conn, "lab.t")
    with pytest.raises(psycopg.Error, match="cannot be renamed"):
        owner_ddl(owner_conn, "ALTER SCHEMA lab RENAME TO lab2")


# ---------------------------------------------------------------------------
# Lossless audit and review (CORE-AUD-001, CORE-AUD-010, CORE-AUD-011)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-010")
def test_review_shows_exact_values_and_precision_changes(app_conn, owner_conn):
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN ratio numeric, ADD COLUMN meta jsonb")
    with audited_transaction(owner_conn, DBA, reason="CC-44: add ratio and meta"):
        rebaseline_table(owner_conn, TABLE)
    with audited_transaction(app_conn, TECH):
        rid = str(app_conn.execute(
            "INSERT INTO em_result (location, cfu, ratio, meta) VALUES ('R', 1, 0.10, '{\"ok\": true}')"
            " RETURNING id").fetchone()[0])
    with audited_transaction(app_conn, TECH, reason="Record result to three places"):
        app_conn.execute("UPDATE em_result SET ratio = 0.100, meta = '{\"ok\": 1}' WHERE id = %s", (rid,))
    with audited_transaction(app_conn, TECH, reason="Record a long result exactly"):
        app_conn.execute("UPDATE em_result SET ratio = 0.12345678901234567890123 WHERE id = %s", (rid,))
    history = record_history(app_conn, TABLE, rid)
    first, second = history[1], history[2]
    assert {(c.field, str(c.old), str(c.new)) for c in first.changes} == {
        ("ratio", "0.10", "0.100"), ("meta", "{'ok': True}", "{'ok': 1}")}
    assert [(c.field, c.new) for c in second.changes] == [("ratio", Decimal("0.12345678901234567890123"))]


# ---------------------------------------------------------------------------
# Unsafe text (CORE-AUD-003, CORE-SIG-012)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-003")
def test_python_and_database_refuse_exactly_the_same_characters(app_conn):
    """Every code point that either side refuses is refused by both."""
    sample = [chr(c) for c in list(range(1, 0x250)) + list(range(0x600, 0x700))
              + list(range(0x1800, 0x1900)) + list(range(0x2000, 0x2100)) + list(range(0xFE00, 0x10000))
              if not 0xD800 <= c <= 0xDFFF]
    db = app_conn.execute("SELECT c, part11.is_safe_text('a' || c || 'b') FROM unnest(%s::text[]) AS c",
                          (sample,)).fetchall()
    mismatched = [hex(ord(c)) for c, safe in db if safe != is_safe_text("a" + c + "b")]
    assert mismatched == []
    assert UNSAFE_TEXT_PATTERN.startswith("[")


@pytest.mark.req("CORE-AUD-003")
@pytest.mark.parametrize("actor, reason, code", [
    ("bob‮admin", None, "P1101"),
    ("x" * 257, None, "P1101"),
    ("lab.tech", "Plate re-read by QA", "P1110"),
    ("lab.tech", "y" * 2001, "P1110"),
])
def test_unsafe_or_overlong_attribution_is_refused(app_conn, actor, reason, code):
    rid = new_record(app_conn)
    with pytest.raises(AuditContextError):
        with audited_transaction(app_conn, actor, reason=reason or "Plate re-read"):
            pass
    with pytest.raises(psycopg.Error) as caught:
        with app_conn.transaction():
            app_conn.execute("SELECT set_config('part11.actor', %s, true), set_config('part11.reason', %s, true),"
                             " set_config('part11.txid', txid_current()::text, true)", (actor, reason or "Plate re-read"))
            app_conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))
    assert caught.value.sqlstate == code


@pytest.mark.req("CORE-SIG-012")
@pytest.mark.parametrize("name, username, comment", [
    ("Jane‮Doe", "jane", None),
    ("Jane Doe", "jane admin", None),
    ("Jane Doe", "jane", "fine\x00"),
    ("Jane Doe", "jane", "bad \ud800 surrogate"),
    ("J\ud800", "jane", None),
])
def test_unsafe_signature_fields_are_refused_cleanly(app_conn, name, username, comment):
    rid = new_record(app_conn)
    signer = principal(REVIEWER_OID, ["EM.Reviewer"], name=name, username=username)
    with pytest.raises(SignatureRejected):
        sign_record(app_conn, signer, TABLE, rid, 1, "REVIEWED", comment=comment)


@pytest.mark.req("CORE-SIG-012")
def test_database_refuses_unsafe_signature_fields_directly(app_conn):
    rid = new_record(app_conn)
    sql = "SELECT part11.sign_record(%s::regclass, %s, 1, 'REVIEWED', %s, %s, %s, %s)"
    auth = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=5)
    for name, username, comment, code in [("Jane‮Doe", "jane", None, "P1201"),
                                          ("Jane Doe", "jane⁦", None, "P1213"),
                                          ("Jane Doe", "jane", "x" * 2001, "P1213"),
                                          ("Jane Doe", "jane", "rtl ‮", "P1213")]:
        with pytest.raises(psycopg.Error) as caught:
            with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature"):
                app_conn.execute(sql, (TABLE, rid, name, username, auth, comment))
        assert caught.value.sqlstate == code, (name, username, comment)


@pytest.mark.req("CORE-SIG-012")
def test_line_breaks_are_allowed_in_signature_comments(app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED", comment="Reviewed plates 1-4.\nNo excursions.")
    assert record_signatures(app_conn, TABLE, rid)[0].comment == "Reviewed plates 1-4.\nNo excursions."


# ---------------------------------------------------------------------------
# Races (CORE-SIG-003, CORE-AUD-011)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-003")
def test_signing_applies_a_window_committed_while_it_waited(database, app_conn, owner_conn):
    rid = new_record(app_conn)
    signer = principal(REVIEWER_OID, ["EM.Reviewer"], auth_age=200)  # fresh under 300 s, stale under 30 s
    with psycopg.connect(_dsn_with(dbname=database)) as admin:
        with audited_transaction(admin, DBA, reason="CC-45: tighten the re-authentication window"):
            admin.execute("UPDATE part11.setting SET value = '30' WHERE key = 'signature_reauth_seconds'")
            result = {}

            def sign():
                with psycopg.connect(app_dsn(database), autocommit=True) as conn:
                    try:
                        sign_record(conn, signer, TABLE, rid, 1, "REVIEWED")
                        result["outcome"] = "signed"
                    except Exception as exc:  # noqa: BLE001
                        result["outcome"] = type(exc).__name__

            thread = threading.Thread(target=sign)
            thread.start()
            time.sleep(0.7)   # the signing waits for the chain lock this transaction holds
        thread.join(15)
    assert result["outcome"] == "ReauthenticationRequired", result


@pytest.mark.req("CORE-AUD-011", "CORE-SYS-009")
@pytest.mark.parametrize("check", ["records", "controls"])
def test_verification_waiting_on_an_approved_rewrite_reports_nothing(database, app_conn, check):
    new_record(app_conn)
    new_record(app_conn)
    results = {}
    with psycopg.connect(_dsn_with(dbname=database)) as admin:
        with audited_transaction(admin, DBA, reason="CC-46: add a column with a rewrite"):
            admin.execute("ALTER TABLE public.em_result ADD COLUMN plate text NOT NULL DEFAULT 'P1',"
                          " ALTER COLUMN cfu TYPE bigint")
            rebaseline_table(admin, TABLE)

            def verify():
                with psycopg.connect(app_dsn(database), autocommit=True) as conn:
                    results["found"] = (verify_records if check == "records" else verify_controls)(conn)

            thread = threading.Thread(target=verify)
            thread.start()
            time.sleep(0.7)
        thread.join(20)
    assert results["found"] == [], results


@pytest.mark.req("CORE-AUD-011")
@pytest.mark.parametrize("function", ["verify_records", "verify_controls"])
def test_verification_refuses_to_run_on_a_stale_snapshot(app_conn, function):
    with app_conn.transaction():
        app_conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        with pytest.raises(psycopg.Error) as caught:
            app_conn.execute(f"SELECT * FROM part11.{function}()")
        assert caught.value.sqlstate == "P1401"
        raise psycopg.Rollback()


@pytest.mark.req("CORE-AUD-002")
@pytest.mark.parametrize("statement", ["ROLLBACK", "COMMIT"])
def test_sql_transaction_control_inside_an_audited_block_is_reported(app_conn, statement):
    rid = new_record(app_conn)
    with pytest.raises(AuditContextError, match="ended inside the block"):
        with audited_transaction(app_conn, TECH, reason="Plate re-read"):
            app_conn.execute("UPDATE em_result SET cfu = 9 WHERE id = %s", (rid,))
            app_conn.execute(statement)


# ---------------------------------------------------------------------------
# Connections, CLI and HTTP (CORE-SYS-007, CORE-SYS-009, CORE-SYS-004, CORE-IAM-002)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-007")
def test_pgservice_is_refused_before_connecting(monkeypatch):
    from part11core.api import check_dsn_security

    monkeypatch.setenv("PGSERVICE", "lims")
    with pytest.raises(ValueError, match="PGSERVICE"):
        check_dsn_security("dbname=x")


@pytest.mark.req("CORE-SYS-009")
def test_cli_malformed_dsn_exits_2(capsys):
    from part11core.__main__ import main

    assert main(["verify", "--dsn", "host='unterminated"]) == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False


@pytest.mark.req("CORE-SYS-009")
def test_cli_warns_when_no_anchor_store_is_configured(database, app_conn, capsys):
    from part11core.__main__ import main

    status = main(["verify", "--dsn", app_dsn(database)])
    report = json.loads(capsys.readouterr().out)
    assert status == 0
    assert any("no anchor store" in w for w in report["warnings"])


@pytest.mark.req("CORE-SYS-004")
def test_refused_signatures_are_logged(database, app_conn, caplog):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    rid = new_record(app_conn)
    part11 = Part11(validator=validator(), dsn=app_dsn(database))
    signer = principal(REVIEWER_OID, ["EM.Reviewer"])
    with caplog.at_level("WARNING", logger="part11core.security"):
        with pytest.raises(HTTPException) as caught:
            part11.sign(signer, TABLE, rid, 7, "REVIEWED")   # wrong version
    assert caught.value.status_code == 409
    assert any("signature refused" in r.getMessage() and REVIEWER_OID in r.getMessage() for r in caplog.records)


@pytest.mark.req("CORE-SYS-004")
def test_write_conflicts_become_503_with_retry_after(database):
    from fastapi import HTTPException

    from part11core.api import Part11
    from tests.test_identity import validator

    part11 = Part11(validator=validator(), dsn=app_dsn(database))
    user = principal(REVIEWER_OID, ["EM.Reviewer"])
    with pytest.raises(HTTPException) as caught:
        with part11.audited(user, reason="Plate re-read"):
            raise psycopg.errors.DeadlockDetected("simulated")
    assert caught.value.status_code == 503 and caught.value.headers["Retry-After"] == "1"


@pytest.mark.req("CORE-SIG-012")
def test_missing_privilege_is_a_server_error_not_a_refused_signature(app_conn, owner_conn):
    rid = new_record(app_conn)
    owner_ddl(owner_conn, "REVOKE EXECUTE ON FUNCTION part11.sign_record(regclass, text, integer, text,"
                          " text, text, timestamptz, text) FROM part11_app")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")


@pytest.mark.req("CORE-IAM-002")
def test_signing_keys_come_from_the_published_key_set_with_limited_refetching(monkeypatch):
    import jwt

    from part11core import identity
    from tests import test_identity as ti

    fetches = []
    published = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(ti.IDP_KEY.public_key())),
                 "kid": "key-1", "use": "sig", "alg": "RS256"}
    outage = {"on": False}

    class FakeClient:
        def __init__(self, url, **kwargs):
            assert kwargs["timeout"] <= 5
            self.url = url

        def get_signing_keys(self, refresh=False):
            fetches.append(refresh)
            if outage["on"]:
                raise jwt.PyJWKClientConnectionError("identity provider unreachable")
            return [jwt.PyJWK.from_dict(published)]

    clock = {"now": 1000.0}
    monkeypatch.setattr(jwt, "PyJWKClient", FakeClient)
    monkeypatch.setattr(identity.time, "monotonic", lambda: clock["now"])
    resolve = identity.jwks_key_resolver("https://login.example/keys", min_refresh_seconds=60)
    validator = identity.TokenValidator(ti.CONFIG, key_resolver=resolve)

    claims = jwt.decode(ti.make_token(), options={"verify_signature": False})
    good = jwt.encode(claims, ti.IDP_KEY, algorithm="RS256", headers={"kid": "key-1"})
    unknown = jwt.encode(claims, ti.IDP_KEY, algorithm="RS256", headers={"kid": "rotated"})
    assert validator.validate(good).actor == ti.USER_OID
    assert len(fetches) == 1                      # the first fetch
    for _ in range(10):                            # unknown keys within the interval: no fetches
        with pytest.raises(identity.AuthenticationError):
            validator.validate(unknown)
    assert len(fetches) == 1
    clock["now"] += 61
    outage["on"] = True
    for _ in range(10):                            # during an outage: one attempt, then none
        with pytest.raises(identity.AuthenticationError):
            validator.validate(unknown)
    assert len(fetches) == 2
    assert validator.validate(good).actor == ti.USER_OID   # the last good key set still works


# ---------------------------------------------------------------------------
# Verification coverage the documents claim (CORE-SYS-006, CORE-SYS-010, CORE-SIG-002)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-006")
def test_a_missing_core_function_is_reported(app_conn, owner_conn):
    superuser_attack(owner_conn, "DROP FUNCTION part11.content_hash(jsonb) CASCADE")
    assert any(p.function == "function part11.content_hash(jsonb)" for p in verify_function_integrity(app_conn))


@pytest.mark.req("CORE-SYS-010")
def test_core_objects_owned_by_another_role_are_reported(app_conn, owner_conn):
    owner_ddl(owner_conn, "ALTER FUNCTION part11.genesis_hash() OWNER TO part11_app")
    assert "core object is not owned by the core schema owner" in problems(app_conn)


def test_signing_finds_the_record_through_its_primary_key(app_conn, owner_conn):
    """Signing must not scan the table: measured from PostgreSQL's own scan counters."""
    rid = new_record(app_conn)

    def scans():
        owner_conn.execute("SELECT pg_stat_clear_snapshot()")
        return owner_conn.execute("SELECT seq_scan, idx_scan FROM pg_stat_user_tables"
                                  " WHERE relid = 'public.em_result'::regclass").fetchone()

    app_conn.execute("SELECT pg_stat_force_next_flush()")
    app_conn.execute("SELECT 1")
    before = scans()
    app_conn.execute("SELECT pg_stat_force_next_flush()")
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    app_conn.execute("SELECT pg_stat_force_next_flush()")
    app_conn.execute("SELECT 1")
    after = scans()
    assert after[0] == before[0], (before, after)       # no sequential scan
    assert after[1] > before[1], (before, after)        # an index scan


# ---------------------------------------------------------------------------
# Upgrades (CORE-SYS-005)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-001")
def test_upgrade_from_0_7_0_keeps_every_check_clean(app_login_role):
    """Install 0.7.0 (migrations 001 to 007), use it, then upgrade to the current version."""
    import uuid

    from part11core import apply_migrations, db
    from tests.conftest import ADMIN_DSN

    name = f"part11_upgrade_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        shipped = db._migration_files()
        old = [m for m in shipped if m[0] < "008"]
        original = db._migration_files
        db._migration_files = lambda: old
        try:
            with psycopg.connect(_dsn_with(dbname=name)) as owner:
                apply_migrations(owner)
        finally:
            db._migration_files = original
        from tests.conftest import legacy_schema

        with legacy_schema(), psycopg.connect(_dsn_with(dbname=name), autocommit=True) as owner:
            owner.execute('CREATE SCHEMA "QC Lab"')
            owner.execute('GRANT USAGE ON SCHEMA "QC Lab" TO part11_app')
            owner.execute(f'CREATE TABLE "QC Lab"."Batch" {TABLE_DDL}')
            register(owner, '"QC Lab"."Batch"')
        with legacy_schema(), psycopg.connect(app_dsn(name), autocommit=True) as app:
            with audited_transaction(app, TECH):
                app.execute('INSERT INTO "QC Lab"."Batch" (id, cfu) VALUES (1, 2)')
            sign_record(app, reviewer(), '"QC Lab"."Batch"', "1", 1, "REVIEWED")
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            assert apply_migrations(owner) == ["008_scope_and_detection.sql", "009_allowlists_and_verification.sql",
                                               "010_chain_guard_and_encoding.sql"]
        with psycopg.connect(app_dsn(name), autocommit=True) as app:
            assert problems(app) == [] and verify_records(app) == []
            assert verify_function_integrity(app) == []
            assert record_signatures(app, '"QC Lab"."Batch"', "1")[0].verified
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


# ---------------------------------------------------------------------------
# Chain position shortcut (CORE-AUD-005, CORE-AUD-006)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-005", "CORE-AUD-006")
def test_chain_stays_intact_across_savepoints_and_a_tampered_position_hint(app_conn):
    from part11core.db import verify_audit_chain
    from part11core.integrity import verify_chain_independently

    with audited_transaction(app_conn, TECH):
        app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('A', 1)")
        with app_conn.transaction():          # savepoint, released
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('B', 2)")
        with app_conn.transaction():          # savepoint, rolled back
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('C', 3)")
            raise psycopg.Rollback()
        app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('D', 4)")
    assert [r[0] for r in app_conn.execute("SELECT location FROM em_result ORDER BY cfu")] == ["A", "B", "D"]
    for hint in ("(0,1)", "garbage", "(999999,1)"):
        with audited_transaction(app_conn, TECH):
            app_conn.execute("SELECT set_config('part11.chain_tid', %s, true)", (hint,))
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('E', 5)")
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('F', 6)")
    assert verify_audit_chain(app_conn) == [] and verify_chain_independently(app_conn) == []
    assert verify_records(app_conn) == []


@pytest.mark.req("CORE-AUD-006")
def test_bulk_writes_in_one_transaction_scale_linearly(app_conn):
    """Each audit entry costs the same however many came before it in the transaction."""
    def timed(n):
        start = time.perf_counter()
        with audited_transaction(app_conn, TECH):
            with app_conn.cursor() as cur:
                cur.executemany("INSERT INTO em_result (location, cfu) VALUES ('R', %s)", [(i,) for i in range(n)])
        return time.perf_counter() - start

    # Best of two runs of each size, so a checkpoint or autovacuum pause cannot decide the result
    small = min(timed(2000), timed(2000))
    large = min(timed(8000), timed(8000))
    assert large < small * 4 * 2.5, (small, large)   # linear is 4x; quadratic would be 16x


@pytest.mark.req("CORE-REC-005")
def test_readme_usage_example_runs_as_written(app_login_role):
    """The README's usage example is executed exactly as published (it once failed)."""
    import re
    import uuid
    from pathlib import Path

    from tests.conftest import ADMIN_DSN

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    block = re.search(r"## Usage\n\n```python\n(.*?)```", readme, re.S).group(1)
    name = f"part11_readme_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        exec(compile(block, "README.md (Usage)", "exec"), {
            "ADMIN_DSN": _dsn_with(dbname=name), "OWNER_ROLE": "postgres", "APP_DSN": app_dsn(name),
            "user_id": TECH, "record_id": str(uuid.uuid4())})
        with psycopg.connect(app_dsn(name), autocommit=True) as app:
            assert problems(app) == [] and verify_records(app) == []
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
