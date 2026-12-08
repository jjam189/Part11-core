"""Regression tests for red-team round 3 against 0.6.0 (CHANGELOG 0.7.0, migration 007)."""

from __future__ import annotations

import psycopg
import pytest

from part11core import MigrationIntegrityError, SignatureRejected, apply_migrations, audited_transaction
from part11core.review import rebaseline_table, record_history, verify_controls, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import DBA, _dsn_with, bypass_controls, owner_ddl
from tests.test_signatures import TABLE, new_record, principal

REVIEWER_OID = "aaaaaaaa-0000-4000-8000-000000000001"
APPROVER_OID = "bbbbbbbb-0000-4000-8000-000000000002"


def problems(conn):
    return [p.problem for p in verify_controls(conn)]


def register(owner_conn, table, reason="CC-20: register table"):
    owner_ddl(owner_conn, f"SELECT part11.register_table('{table}')", reason=reason)


# ---------------------------------------------------------------------------
# Registry names (CORE-REC-005, CORE-REC-006)
# ---------------------------------------------------------------------------
TABLE_DDL = "(id int PRIMARY KEY, cfu int NOT NULL, version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)"


@pytest.mark.req("CORE-REC-006")
def test_dotted_names_cannot_collide(owner_conn):
    owner_conn.execute('CREATE SCHEMA "lab.qc"')
    owner_conn.execute("CREATE SCHEMA lab")
    owner_conn.execute(f'CREATE TABLE "lab.qc".batch {TABLE_DDL}')
    owner_conn.execute(f'CREATE TABLE lab."qc.batch" {TABLE_DDL}')
    register(owner_conn, '"lab.qc".batch')
    register(owner_conn, 'lab."qc.batch"')
    names = sorted(r[0] for r in owner_conn.execute(
        "SELECT table_name FROM part11.regulated_table WHERE table_name LIKE '%batch%'").fetchall())
    assert names == ['"lab.qc".batch', 'lab."qc.batch"']


@pytest.mark.req("CORE-REC-006")
def test_a_name_with_history_is_never_reused(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    owner_ddl(owner_conn, "ALTER TABLE public.em_result RENAME TO em_result_retired", reason="CC-21: retire table")
    owner_conn.execute(
        "CREATE TABLE public.em_result (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), location text NOT NULL,"
        " cfu integer NOT NULL, version integer NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)"
    )
    with pytest.raises(psycopg.Error, match="already has audit history"):
        register(owner_conn, "public.em_result")


@pytest.mark.req("CORE-REC-005")
@pytest.mark.parametrize("ddl, message", [
    (f"CREATE UNLOGGED TABLE public.t {TABLE_DDL}", "logged, non-temporary"),
    ("CREATE TABLE public.t (id int PRIMARY KEY, amount money, version int NOT NULL, is_deleted boolean NOT NULL)", "money column"),
])
def test_unlogged_tables_and_money_columns_are_refused(owner_conn, ddl, message):
    owner_conn.execute(ddl)
    with pytest.raises(psycopg.Error, match=message):
        register(owner_conn, "public.t")


@pytest.mark.req("CORE-REC-005", "CORE-AUD-008")
def test_registration_requires_attribution_and_is_audited(app_conn, owner_conn):
    owner_conn.execute(f"CREATE TABLE public.t {TABLE_DDL}")
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        owner_conn.execute("SELECT part11.register_table('public.t')")
    register(owner_conn, "public.t", reason="CC-22: register assay table")
    actor, reason, data = app_conn.execute(
        "SELECT actor, reason, new_data FROM part11.audit_log WHERE action = 'CONFIG' AND table_name = 'public.t'"
    ).fetchone()
    assert (actor, reason, data["registered"]) == (DBA, "CC-22: register assay table", True)


# ---------------------------------------------------------------------------
# Configuration reconciliation (CORE-AUD-008)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-AUD-008")
def test_seed_configuration_is_baselined_in_the_audit_trail(app_conn):
    keys = {r[0] for r in app_conn.execute(
        "SELECT record_id FROM part11.audit_log WHERE action = 'CONFIG' AND table_name LIKE 'part11.%'").fetchall()}
    assert {"signature_reauth_seconds", "clock_skew_seconds", "REVIEWED", "APPROVED", "APPROVED/REVIEWED"} <= keys
    assert verify_controls(app_conn) == []


@pytest.mark.req("CORE-AUD-008", "CORE-SIG-006")
@pytest.mark.parametrize("table, change", [
    ("part11.signature_exclusion", "DELETE FROM part11.signature_exclusion"),
    ("part11.setting", "UPDATE part11.setting SET value = '3600' WHERE key = 'signature_reauth_seconds'"),
    ("part11.signature_meaning", "INSERT INTO part11.signature_meaning VALUES ('WITNESSED', 'Witnessed')"),
])
def test_configuration_changed_behind_the_controls_is_reported(app_conn, owner_conn, table, change):
    bypass_controls(owner_conn, [table], change)
    assert any("differs from its audited state" in p for p in problems(app_conn))


# ---------------------------------------------------------------------------
# Signatures after rebaseline; signing inputs (CORE-SIG-005, CORE-SIG-012)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SIG-005", "CORE-AUD-011")
def test_signature_on_a_rebaselined_version_verifies(app_conn, owner_conn):
    rid = new_record(app_conn)
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text", reason="CC-23: add note")
    with audited_transaction(owner_conn, DBA, reason="CC-23: rebaseline after adding note"):
        rebaseline_table(owner_conn, TABLE)
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert sig.verified is True and sig.applies_to_current is True
    assert [e.action for e in record_history(app_conn, TABLE, rid)] == ["INSERT", "SCHEMA", "SIGN"]


@pytest.mark.req("CORE-SIG-012")
@pytest.mark.parametrize("record_id, version, message", [
    ("abc\x00def", 1, "record ID"),
    ("x" * 300, 1, "record ID"),
    ("00000000-0000-4000-8000-000000000000", 2**40, "positive integer"),
    ("00000000-0000-4000-8000-000000000000", 0, "positive integer"),
    ("not-a-uuid", 1, "not found"),
])
def test_invalid_signing_targets_are_rejected_not_server_errors(app_conn, record_id, version, message):
    with pytest.raises(SignatureRejected, match=message):
        sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, record_id, version, "REVIEWED")


@pytest.mark.req("CORE-SIG-012")
def test_signing_an_unknown_table_is_a_rejection(app_conn):
    rid = new_record(app_conn)
    with pytest.raises(SignatureRejected):
        sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), "public.no_such_table", rid, 1, "REVIEWED")


@pytest.mark.req("CORE-SIG-002")
def test_record_lookup_uses_the_primary_key(app_conn, owner_conn):
    rid = new_record(app_conn)
    plan = "\n".join(r[0] for r in owner_conn.execute(
        "EXPLAIN SELECT 1 FROM public.em_result t WHERE t.id = CAST(%s AS uuid) AND t.id::text = %s", (rid, rid)).fetchall())
    assert "Index" in plan


# ---------------------------------------------------------------------------
# Migrations (CORE-SYS-001)
# ---------------------------------------------------------------------------
@pytest.mark.req("CORE-SYS-001")
def test_database_migrated_by_a_newer_version_is_refused(database, owner_conn):
    bypass_controls(owner_conn, ["part11.schema_migration"],
                    "INSERT INTO part11.schema_migration (name, sha256) VALUES ('999_future.sql', 'x')")
    with psycopg.connect(_dsn_with(dbname=database)) as conn:
        with pytest.raises(MigrationIntegrityError, match="999_future.sql"):
            apply_migrations(conn)


@pytest.mark.req("CORE-AUD-011")
def test_verify_records_is_clean_with_both_reviewers(app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, principal(REVIEWER_OID, ["EM.Reviewer"]), TABLE, rid, 1, "REVIEWED")
    sign_record(app_conn, principal(APPROVER_OID, ["EM.Approver"]), TABLE, rid, 1, "APPROVED")
    assert verify_records(app_conn) == [] and verify_controls(app_conn) == []


@pytest.mark.req("CORE-REC-005", "CORE-SYS-010")
def test_table_depending_on_a_custom_function_cannot_be_registered(owner_conn):
    owner_conn.execute("CREATE FUNCTION public.in_spec(v int) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT v <= 100 $$")
    owner_conn.execute(
        "CREATE TABLE public.t (id int PRIMARY KEY, cfu int NOT NULL CHECK (public.in_spec(cfu)),"
        " version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)"
    )
    with pytest.raises(psycopg.Error, match="depends on functions outside pg_catalog and part11"):
        register(owner_conn, "public.t")
