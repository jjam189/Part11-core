"""Hash chain: verification passes on an intact trail and detects tampering.

Tampering is simulated as a superuser who disables the control triggers, edits data and
restores the triggers: the strongest attacker the database itself can host.
"""

from __future__ import annotations

import pytest

from part11core import audit_chain_head, audited_transaction, verify_audit_chain
from tests.conftest import audit_base, bypass_controls

USER = "jane.doe@client.example"


def build_history(conn, n=5):
    ids = []
    for i in range(n):
        with audited_transaction(conn, USER):
            ids.append(
                conn.execute(
                    "INSERT INTO em_result (location, cfu) VALUES (%s, %s) RETURNING id",
                    (f"Room {100 + i}", i),
                ).fetchone()[0]
            )
    with audited_transaction(conn, USER, reason="re-read"):
        conn.execute("UPDATE em_result SET cfu = 7 WHERE id = %s", (ids[0],))
    return ids


def tamper(owner_conn, sql):
    bypass_controls(owner_conn, ["part11.audit_log"], sql)


@pytest.mark.req("CORE-AUD-006")
def test_intact_chain_verifies_clean(app_conn):
    build_history(app_conn)
    assert verify_audit_chain(app_conn) == []
    head = audit_chain_head(app_conn)
    assert head is not None and len(head[1]) == 64


@pytest.mark.req("CORE-AUD-006")
def test_altered_entry_is_detected(app_conn, owner_conn):
    base = audit_base(app_conn)
    build_history(app_conn)
    tamper(owner_conn, f"UPDATE part11.audit_log SET actor = 'someone.else' WHERE id = {base + 3}")
    problems = verify_audit_chain(app_conn)
    assert [p.entry_id for p in problems] == [base + 3]
    assert "altered" in problems[0].problem


@pytest.mark.req("CORE-AUD-006")
def test_altered_values_are_detected(app_conn, owner_conn):
    base = audit_base(app_conn)
    build_history(app_conn)
    tamper(
        owner_conn,
        f"UPDATE part11.audit_log SET new_data = jsonb_set(new_data, '{{cfu}}', '0') WHERE id = {base + 6}",
    )
    assert [p.entry_id for p in verify_audit_chain(app_conn)] == [base + 6]


@pytest.mark.req("CORE-AUD-006")
def test_removed_entry_is_detected(app_conn, owner_conn):
    base = audit_base(app_conn)
    build_history(app_conn)
    tamper(owner_conn, f"DELETE FROM part11.audit_log WHERE id = {base + 2}")
    problems = verify_audit_chain(app_conn)
    assert {p.entry_id for p in problems} == {base + 3}
    assert any("not consecutive" in p.problem for p in problems)
    assert any("missing" in p.problem for p in problems)


@pytest.mark.req("CORE-AUD-006")
def test_rehashed_forgery_breaks_the_following_link(app_conn, owner_conn):
    """An attacker who alters an entry and recomputes its own hash still breaks the chain."""
    base = audit_base(app_conn)
    build_history(app_conn)
    tamper(
        owner_conn,
        "UPDATE part11.audit_log SET actor = 'someone.else',"
        " row_hash = part11.audit_row_hash(prev_hash, id, occurred_at, 'someone.else', reason,"
        f" table_name, record_id, action, record_version, old_data, new_data) WHERE id = {base + 3}",
    )
    problems = verify_audit_chain(app_conn)
    assert [p.entry_id for p in problems] == [base + 4]


@pytest.mark.req("CORE-AUD-006")
def test_rolled_back_transactions_do_not_break_the_chain(app_conn):
    build_history(app_conn, n=2)
    with pytest.raises(RuntimeError):
        with audited_transaction(app_conn, USER):
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 900', 1)")
            raise RuntimeError("simulated failure after the audit row was written")
    build_history(app_conn, n=2)
    assert verify_audit_chain(app_conn) == []


@pytest.mark.req("CORE-AUD-006")
def test_concurrent_writers_keep_the_chain_intact(database, app_conn):
    """Several connections writing at once must still produce one unbroken chain."""
    import threading

    import psycopg

    from tests.conftest import APP_PASSWORD, APP_ROLE, _dsn_with

    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)
    errors: list[BaseException] = []

    def writer(n: int) -> None:
        try:
            with psycopg.connect(dsn) as conn:
                for i in range(20):
                    with audited_transaction(conn, f"user{n}@client.example"):
                        conn.execute(
                            "INSERT INTO em_result (location, cfu) VALUES (%s, %s)",
                            (f"Room {n}", i),
                        )
        except BaseException as exc:  # surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert app_conn.execute(
        "SELECT count(*) FROM part11.audit_log WHERE actor LIKE 'user%%@client.example'"
    ).fetchone()[0] == 80
    assert verify_audit_chain(app_conn) == []


@pytest.mark.req("CORE-AUD-006")
@pytest.mark.parametrize("level", ["REPEATABLE_READ", "SERIALIZABLE"])
def test_repeatable_read_writers_cannot_fork_the_chain(database, app_conn, level):
    """Under REPEATABLE READ or SERIALIZABLE, a writer whose snapshot predates another writer's
    commit must fail with a serialization error (never fork the chain or commit)."""
    import threading

    import psycopg
    from psycopg import IsolationLevel

    from tests.conftest import APP_PASSWORD, APP_ROLE, _dsn_with

    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)
    first = psycopg.connect(dsn)
    second = psycopg.connect(dsn)
    for c in (first, second):
        c.isolation_level = getattr(IsolationLevel, level)

    outcome: dict[str, object] = {}
    second_started = threading.Event()

    def second_writer() -> None:
        try:
            with audited_transaction(second, "user2@client.example"):
                second_started.set()  # snapshot taken by the attribution statements
                second.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 2', 2)")
            outcome["result"] = "committed"
        except psycopg.errors.SerializationFailure:
            outcome["result"] = "serialization_failure"
        except BaseException as exc:
            outcome["result"] = exc

    try:
        with audited_transaction(first, "user1@client.example"):
            first.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 1', 1)")
            t = threading.Thread(target=second_writer)
            t.start()
            second_started.wait(5)
            import time as _t

            _t.sleep(0.5)  # let the second writer block behind the first
        t.join(10)
    finally:
        first.close()
        second.close()

    assert outcome["result"] == "serialization_failure", outcome
    assert verify_audit_chain(app_conn) == []


@pytest.mark.req("CORE-AUD-006")
def test_entry_ids_are_gapless_despite_rollbacks(app_conn):
    build_history(app_conn, n=2)
    with pytest.raises(RuntimeError):
        with audited_transaction(app_conn, USER):
            app_conn.execute("INSERT INTO em_result (location, cfu) VALUES ('Room 900', 1)")
            raise RuntimeError("rolled back")
    build_history(app_conn, n=1)
    ids = [r[0] for r in app_conn.execute("SELECT id FROM part11.audit_log ORDER BY id").fetchall()]
    assert ids == list(range(1, len(ids) + 1))


@pytest.mark.req("CORE-AUD-006")
def test_removal_of_newest_entry_is_detected(app_conn, owner_conn):
    build_history(app_conn)
    newest = app_conn.execute("SELECT max(id) FROM part11.audit_log").fetchone()[0]
    tamper(owner_conn, f"DELETE FROM part11.audit_log WHERE id = {newest}")
    problems = verify_audit_chain(app_conn)
    assert len(problems) == 1 and "chain state" in problems[0].problem
