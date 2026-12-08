"""DDL change control (CORE-SYS-008, migration 005).

Every schema change on a regulated table or the core schema must be attributed with a reason
and is written to the audit trail; unattributed changes are rolled back.
"""

from __future__ import annotations

import psycopg
import pytest

from part11core import audited_transaction, verify_audit_chain
from part11core.integrity import verify_chain_independently
from part11core.review import verify_controls
from tests.conftest import DBA, owner_ddl
from tests.test_signatures import new_record

UNATTRIBUTED = [
    "ALTER TABLE public.em_result DISABLE TRIGGER part11_no_delete",
    "ALTER TABLE public.em_result RENAME TO em_renamed",
    "ALTER TABLE public.em_result ADD COLUMN note text",
    "ALTER TABLE public.em_result ALTER COLUMN cfu TYPE bigint",
    "CREATE INDEX em_loc_idx ON public.em_result (location)",
    "CREATE RULE sneaky AS ON DELETE TO public.em_result DO INSTEAD NOTHING",
    "DROP TRIGGER part11_no_delete ON public.em_result",
    "DROP TABLE public.em_result",
    "CREATE FUNCTION part11.backdoor() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$",
    "ALTER FUNCTION part11.verify_audit_chain() SET search_path = public",
    "ALTER TABLE part11.audit_log DISABLE TRIGGER audit_log_no_update_delete",
]


def ddl_entries(conn):
    return conn.execute(
        "SELECT actor, reason, table_name, record_id, new_data ->> 'command_tag', new_data ? 'dropped'"
        " FROM part11.audit_log WHERE action = 'DDL' AND actor NOT LIKE 'migration-runner:%%' ORDER BY id"
    ).fetchall()


@pytest.mark.req("CORE-SYS-008")
@pytest.mark.parametrize("ddl", UNATTRIBUTED)
def test_unattributed_ddl_on_controlled_objects_is_rolled_back(app_conn, owner_conn, ddl):
    new_record(app_conn)
    # Refused for lack of attribution, or refused outright even if attributed (renames, rules,
    # dropping or disabling core triggers, dropping the table)
    with pytest.raises(psycopg.Error, match="no user is attributed|cannot be renamed|would break the rules|cannot be dropped"):
        owner_conn.execute(ddl)
    assert verify_controls(app_conn) == []  # nothing changed


@pytest.mark.req("CORE-SYS-008")
def test_ddl_without_reason_is_rolled_back(owner_conn):
    with pytest.raises(psycopg.Error, match="reason for change is required"):
        with audited_transaction(owner_conn, DBA):
            owner_conn.execute("ALTER TABLE public.em_result ADD COLUMN note text")


@pytest.mark.req("CORE-SYS-008")
def test_attributed_ddl_is_audited(app_conn, owner_conn):
    owner_ddl(owner_conn, "ALTER TABLE public.em_result ADD COLUMN note text", reason="CC-2026-040: add note")
    owner_ddl(owner_conn, "CREATE INDEX em_note_idx ON public.em_result (note)", reason="CC-2026-041: index")
    owner_ddl(owner_conn, "DROP INDEX public.em_note_idx", reason="CC-2026-042: drop index")
    entries = ddl_entries(app_conn)
    assert entries[0][:5] == (DBA, "CC-2026-040: add note", "public.em_result", "public.em_result", "ALTER TABLE")
    assert any(e[5] and "em_note_idx" in e[3] for e in entries), entries
    assert verify_audit_chain(app_conn) == [] and verify_chain_independently(app_conn) == []
    assert verify_controls(app_conn) == []
    # Core control triggers cannot be dropped or disabled, even under attribution
    for ddl in ("DROP TRIGGER part11_no_delete ON public.em_result",
                "ALTER TABLE public.em_result DISABLE TRIGGER part11_no_delete",
                "ALTER TABLE public.em_result ENABLE TRIGGER part11_after_write"):
        with pytest.raises(psycopg.Error, match="cannot be dropped"):
            owner_ddl(owner_conn, ddl, reason="CC-2026-043: weaken a control")


@pytest.mark.req("CORE-SYS-008")
def test_unrelated_ddl_is_not_affected(owner_conn):
    owner_conn.execute("CREATE TABLE public.scratch (x int)")
    owner_conn.execute("ALTER TABLE public.scratch ADD COLUMN y int")
    owner_conn.execute("DROP TABLE public.scratch")


@pytest.mark.req("CORE-SYS-008")
def test_migrations_are_attributed_in_the_audit_trail(app_conn):
    actors = {r[0] for r in app_conn.execute(
        "SELECT DISTINCT actor FROM part11.audit_log WHERE action = 'DDL'"
    ).fetchall()}
    assert "migration-runner:005_ddl_change_control.sql" in actors


@pytest.mark.req("CORE-SYS-008")
def test_disabled_change_control_is_reported(app_conn, owner_conn):
    owner_conn.execute("ALTER EVENT TRIGGER part11_ddl_change_control DISABLE")
    assert any("not enabled ALWAYS" in p.problem for p in verify_controls(app_conn))
    owner_conn.execute("DROP EVENT TRIGGER part11_ddl_drop_control")
    assert any("not installed" in p.problem for p in verify_controls(app_conn))
