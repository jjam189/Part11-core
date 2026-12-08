"""Versioned regulated records: no hard deletion, server-controlled versions."""

from __future__ import annotations

import psycopg
import pytest

from part11core import audited_transaction

USER = "jane.doe@client.example"


def insert_result(conn, cfu=0):
    with audited_transaction(conn, USER):
        return conn.execute(
            "INSERT INTO em_result (location, cfu) VALUES ('Room 101', %s) RETURNING id", (cfu,)
        ).fetchone()[0]


@pytest.mark.req("CORE-REC-001")
def test_hard_delete_is_blocked_for_application(app_conn):
    rid = insert_result(app_conn)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with audited_transaction(app_conn, USER, reason="cleanup"):
            app_conn.execute("DELETE FROM em_result WHERE id = %s", (rid,))


@pytest.mark.req("CORE-REC-001")
def test_hard_delete_is_blocked_even_for_owner(app_conn, owner_conn):
    rid = insert_result(app_conn)
    with pytest.raises(psycopg.Error, match="hard deletion is not permitted"):
        with owner_conn.transaction():
            owner_conn.execute("DELETE FROM em_result WHERE id = %s", (rid,))


@pytest.mark.req("CORE-REC-001", "CORE-AUD-001")
def test_soft_delete_is_recorded_as_its_own_action(app_conn):
    rid = insert_result(app_conn)
    with audited_transaction(app_conn, USER, reason="Plate assigned to wrong location"):
        app_conn.execute("UPDATE em_result SET is_deleted = true WHERE id = %s", (rid,))
    action, reason = app_conn.execute(
        "SELECT action, reason FROM part11.audit_log WHERE record_id = %s ORDER BY id DESC LIMIT 1",
        (str(rid),),
    ).fetchone()
    assert action == "SOFT_DELETE"
    assert reason == "Plate assigned to wrong location"
    assert app_conn.execute("SELECT count(*) FROM em_result").fetchone()[0] == 1


@pytest.mark.req("CORE-REC-002")
def test_version_starts_at_one_and_increments_on_each_change(app_conn):
    rid = insert_result(app_conn)
    for cfu in (1, 2, 3):
        with audited_transaction(app_conn, USER, reason="re-read"):
            app_conn.execute("UPDATE em_result SET cfu = %s WHERE id = %s", (cfu, rid))
    assert app_conn.execute("SELECT version FROM em_result WHERE id = %s", (rid,)).fetchone()[0] == 4


@pytest.mark.req("CORE-REC-002")
def test_client_supplied_version_is_ignored(app_conn):
    with audited_transaction(app_conn, USER):
        rid = app_conn.execute(
            "INSERT INTO em_result (location, cfu, version) VALUES ('Room 101', 0, 50) RETURNING id"
        ).fetchone()[0]
    with audited_transaction(app_conn, USER, reason="attempt to skip versions"):
        app_conn.execute("UPDATE em_result SET version = 1, cfu = 1 WHERE id = %s", (rid,))
    assert app_conn.execute("SELECT version FROM em_result WHERE id = %s", (rid,)).fetchone()[0] == 2


@pytest.mark.req("CORE-REC-003")
def test_deleted_record_cannot_be_changed_or_restored(app_conn):
    rid = insert_result(app_conn)
    with audited_transaction(app_conn, USER, reason="entered in error"):
        app_conn.execute("UPDATE em_result SET is_deleted = true WHERE id = %s", (rid,))
    for statement in (
        "UPDATE em_result SET cfu = 9 WHERE id = %s",
        "UPDATE em_result SET is_deleted = false WHERE id = %s",
    ):
        with pytest.raises(psycopg.Error, match="is deleted and cannot be changed"):
            with audited_transaction(app_conn, USER, reason="attempt"):
                app_conn.execute(statement, (rid,))


@pytest.mark.req("CORE-REC-003")
def test_record_cannot_be_created_already_deleted(app_conn):
    with pytest.raises(psycopg.Error, match="deleted state"):
        with audited_transaction(app_conn, USER):
            app_conn.execute(
                "INSERT INTO em_result (location, cfu, is_deleted) VALUES ('Room 101', 0, true)"
            )


@pytest.mark.req("CORE-REC-004")
def test_truncate_of_regulated_table_is_blocked(app_conn, owner_conn):
    insert_result(app_conn)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app_conn.transaction():
            app_conn.execute("TRUNCATE em_result")
    with pytest.raises(psycopg.Error, match="hard deletion is not permitted"):
        with owner_conn.transaction():
            owner_conn.execute("TRUNCATE em_result")


@pytest.mark.req("CORE-REC-005")
def test_register_table_rejects_table_missing_required_columns(owner_conn):
    owner_conn.execute("CREATE TABLE public.bad_table (id uuid PRIMARY KEY)")
    with pytest.raises(psycopg.Error, match="missing required column"):
        owner_conn.execute("SELECT part11.register_table('public.bad_table')")
