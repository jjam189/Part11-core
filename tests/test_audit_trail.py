"""Audit trail controls: attribution, reasons for change, content and immutability."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from part11core import AuditContextError, audited_transaction

USER = "jane.doe@client.example"


def insert_result(conn, location="Room 101 settle plate", cfu=0):
    with audited_transaction(conn, USER):
        return conn.execute(
            "INSERT INTO em_result (location, cfu) VALUES (%s, %s) RETURNING id",
            (location, cfu),
        ).fetchone()[0]


def audit_rows(conn, record_id):
    return conn.execute(
        "SELECT actor, reason, action, record_version, old_data, new_data, occurred_at, table_name"
        " FROM part11.audit_log WHERE record_id = %s ORDER BY id",
        (str(record_id),),
    ).fetchall()


@pytest.mark.req("CORE-AUD-001")
def test_insert_creates_attributed_audit_entry(app_conn):
    rid = insert_result(app_conn, cfu=2)
    rows = audit_rows(app_conn, rid)
    assert len(rows) == 1
    actor, reason, action, version, old, new, _, table = rows[0]
    assert (actor, action, version, table) == (USER, "INSERT", 1, "public.em_result")
    assert old is None
    assert new["cfu"] == 2


@pytest.mark.req("CORE-AUD-001")
def test_update_records_old_and_new_values_and_reason(app_conn):
    rid = insert_result(app_conn, cfu=2)
    with audited_transaction(app_conn, USER, reason="Transcription error corrected per plate read"):
        app_conn.execute("UPDATE em_result SET cfu = 3 WHERE id = %s", (rid,))
    actor, reason, action, version, old, new, _, _ = audit_rows(app_conn, rid)[-1]
    assert action == "UPDATE"
    assert reason == "Transcription error corrected per plate read"
    assert version == 2
    assert old["cfu"] == 2 and new["cfu"] == 3


@pytest.mark.req("CORE-AUD-002")
def test_write_without_attributed_user_is_rejected(app_conn):
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        with app_conn.transaction():
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 101', 0)")
    assert app_conn.execute("SELECT count(*) FROM em_result").fetchone()[0] == 0


@pytest.mark.req("CORE-AUD-002")
def test_blank_actor_is_rejected_before_reaching_database(app_conn):
    with pytest.raises(AuditContextError):
        with audited_transaction(app_conn, "   "):
            pass


@pytest.mark.req("CORE-AUD-002")
def test_attribution_does_not_leak_into_next_transaction(app_conn):
    insert_result(app_conn)
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        with app_conn.transaction():
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 102', 0)")


@pytest.mark.req("CORE-AUD-003")
def test_update_without_reason_is_rejected(app_conn):
    rid = insert_result(app_conn)
    with pytest.raises(psycopg.Error, match="reason for change is required"):
        with audited_transaction(app_conn, USER):
            app_conn.execute("UPDATE em_result SET cfu = 5 WHERE id = %s", (rid,))
    assert app_conn.execute("SELECT cfu FROM em_result WHERE id = %s", (rid,)).fetchone()[0] == 0


@pytest.mark.req("CORE-AUD-003")
def test_soft_delete_without_reason_is_rejected(app_conn):
    rid = insert_result(app_conn)
    with pytest.raises(psycopg.Error, match="reason for change is required"):
        with audited_transaction(app_conn, USER):
            app_conn.execute("UPDATE em_result SET is_deleted = true WHERE id = %s", (rid,))


@pytest.mark.req("CORE-AUD-004")
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE part11.audit_log SET actor = 'someone.else'",
        "DELETE FROM part11.audit_log",
        "TRUNCATE part11.audit_log",
    ],
)
def test_application_role_cannot_alter_audit_trail(app_conn, statement):
    insert_result(app_conn)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app_conn.transaction():
            app_conn.execute(statement)


@pytest.mark.req("CORE-AUD-004")
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE part11.audit_log SET actor = 'someone.else'",
        "DELETE FROM part11.audit_log",
        "TRUNCATE part11.audit_log",
    ],
)
def test_even_schema_owner_cannot_alter_audit_trail_while_controls_active(
    app_conn, owner_conn, statement
):
    insert_result(app_conn)
    with pytest.raises(psycopg.Error, match="append-only"):
        with owner_conn.transaction():
            owner_conn.execute(statement)


@pytest.mark.req("CORE-AUD-005")
def test_application_role_cannot_write_audit_entries_directly(app_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app_conn.transaction():
            app_conn.execute(
                "INSERT INTO part11.audit_log (id, occurred_at, actor, table_name, record_id,"
                " action, record_version, new_data, prev_hash, row_hash)"
                " VALUES (999, now(), 'forged', 't', '1', 'INSERT', 1, '{}', 'x', 'y')"
            )
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with audited_transaction(app_conn, USER):
            app_conn.execute(
                "SELECT part11.write_audit('t', '1', 'INSERT', 1, NULL, '{}'::jsonb)"
            )


@pytest.mark.req("CORE-AUD-007")
def test_timestamp_comes_from_database_server_clock(app_conn):
    rid = insert_result(app_conn)
    occurred_at = audit_rows(app_conn, rid)[0][6]
    server_now = app_conn.execute("SELECT now()").fetchone()[0]
    assert occurred_at.tzinfo is not None
    assert abs(server_now - occurred_at) < timedelta(seconds=5)
    # The writer takes no timestamp argument, so a client cannot supply one.
    args = app_conn.execute(
        "SELECT pg_get_function_identity_arguments('part11.write_audit'::regproc)"
    ).fetchone()[0]
    assert "timestamp" not in args


@pytest.mark.req("CORE-AUD-002")
def test_audited_block_cannot_nest_inside_open_transaction(database):
    from tests.conftest import APP_PASSWORD, APP_ROLE, _dsn_with

    with psycopg.connect(_dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)) as conn:
        conn.execute("SELECT 1")  # opens an implicit transaction
        with pytest.raises(AuditContextError, match="open transaction"):
            with audited_transaction(conn, USER):
                pass
