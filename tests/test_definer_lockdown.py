"""Regression tests for the red-team privilege escalation (CHANGELOG 0.4.0, migration 004).

The original attack: the application role plants a temporary view whose column calls its own
function, then passes the view to a privileged function that runs dynamic SQL on it, so the
planted function executes as the schema owner. The fix is layered:
  1. privileged functions run dynamic SQL only on relations resolved through the registry;
  2. the application role cannot create temporary objects at all.
Each layer is tested on its own, with the other deliberately removed.
"""

from __future__ import annotations

import psycopg
import pytest

from part11core.review import verify_controls


def plant_attack(app_conn) -> int:
    """Create the attacker's temp view and loot table. Returns the view's OID."""
    app_conn.execute("CREATE TEMP TABLE loot (who text)")
    app_conn.execute("GRANT ALL ON loot TO PUBLIC")
    app_conn.execute(
        "CREATE FUNCTION pg_temp.evil() RETURNS text LANGUAGE plpgsql VOLATILE AS $f$"
        " BEGIN INSERT INTO loot SELECT current_user; RETURN 'x'; END $f$"
    )
    app_conn.execute(
        "CREATE TEMP VIEW evil_v AS SELECT pg_temp.evil() AS id, false AS is_deleted, 1 AS version"
    )
    app_conn.execute("GRANT SELECT ON evil_v TO PUBLIC")
    return app_conn.execute("SELECT 'pg_temp.evil_v'::regclass::oid").fetchone()[0]


@pytest.fixture()
def temp_regranted(database, owner_conn):
    """Simulate a deployment where a DBA never revoked TEMPORARY, to test layer 1 alone."""
    owner_conn.execute(f'GRANT TEMPORARY ON DATABASE "{database}" TO part11_app')
    yield


@pytest.mark.req("CORE-SYS-005")
def test_application_role_cannot_create_temporary_objects(app_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("CREATE TEMP TABLE scratch (x int)")


@pytest.mark.req("CORE-SYS-005")
def test_record_signatures_refuses_unregistered_relations(temp_regranted, app_conn):
    view_oid = plant_attack(app_conn)
    with pytest.raises(psycopg.Error, match="not a registered regulated table"):
        app_conn.execute("SELECT * FROM part11.record_signatures(%s::oid::regclass, 'x')", (view_oid,)).fetchall()
    assert app_conn.execute("SELECT count(*) FROM loot").fetchone()[0] == 0  # evil() never ran


@pytest.mark.req("CORE-SYS-005")
def test_sign_record_refuses_unregistered_relations(temp_regranted, app_conn):
    view_oid = plant_attack(app_conn)
    with pytest.raises(psycopg.Error, match="not a registered regulated table"):
        with app_conn.transaction():
            app_conn.execute(
                "SELECT set_config('part11.actor', 'attacker', true),"
                " set_config('part11.txid', txid_current()::text, true)"
            )
            app_conn.execute(
                "SELECT part11.sign_record(%s::oid::regclass, 'x', 1, 'REVIEWED', 'A', 'a', date_trunc('second', now()))",
                (view_oid,),
            )
    assert app_conn.execute("SELECT count(*) FROM loot").fetchone()[0] == 0


@pytest.mark.req("CORE-SYS-005")
@pytest.mark.parametrize("relation", ["part11.setting", "part11.audit_log", "pg_catalog.pg_authid"])
def test_record_signatures_refuses_core_and_catalog_relations(app_conn, relation):
    with pytest.raises(psycopg.Error, match="not a registered regulated table"):
        app_conn.execute(f"SELECT * FROM part11.record_signatures('{relation}'::regclass, 'x')").fetchall()


@pytest.mark.req("CORE-SYS-005")
def test_temp_tables_cannot_be_registered(owner_conn):
    owner_conn.execute(
        "CREATE TEMP TABLE t (id int PRIMARY KEY, version int NOT NULL, is_deleted boolean NOT NULL)"
    )
    with pytest.raises(psycopg.Error, match="non-temporary table"):
        owner_conn.execute("SELECT part11.register_table('pg_temp.t')")


@pytest.mark.req("CORE-SYS-005")
def test_verify_controls_reports_temporary_rights(temp_regranted, app_conn):
    assert any("temporary objects" in p.problem for p in verify_controls(app_conn))


@pytest.mark.req("CORE-SYS-002")
def test_no_core_function_is_executable_by_public(owner_conn, app_conn):
    public_fns = owner_conn.execute(
        "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = 'part11' AND has_function_privilege('public', p.oid, 'EXECUTE')"
    ).fetchall()
    assert public_fns == []
    from tests.conftest import owner_ddl

    owner_ddl(owner_conn, "GRANT EXECUTE ON FUNCTION part11.content_hash(jsonb) TO PUBLIC")
    assert any("content_hash" in p.object_name for p in verify_controls(app_conn))


@pytest.mark.req("CORE-SYS-005")
def test_every_privileged_dynamic_sql_function_is_covered():
    """Guard for future code: every SECURITY DEFINER function that takes a regclass must be
    listed here and have a test above proving it refuses unregistered relations."""
    import re
    from importlib import resources

    folder = resources.files("part11core") / "migrations"
    sql = "".join((folder / n).read_text() for n in sorted(p.name for p in folder.iterdir()))
    definers_with_regclass = set()
    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+part11\.(\w+)\(([^)]*)\)(.*?)\$\$", sql, re.S):
        name, args, header = m.groups()
        if "regclass" in args and "SECURITY DEFINER" in header:
            definers_with_regclass.add(name)
    assert definers_with_regclass == {"sign_record", "record_signatures", "rebaseline_table"}


@pytest.mark.req("CORE-SYS-005")
def test_rebaseline_refuses_unregistered_relations(temp_regranted, owner_conn):
    from part11core import audited_transaction

    owner_conn.execute("CREATE TABLE public.unregistered (id int PRIMARY KEY)")
    with pytest.raises(psycopg.Error, match="not a registered regulated table"):
        with audited_transaction(owner_conn, "dba@client.example", reason="CC-1: schema change"):
            owner_conn.execute("SELECT part11.rebaseline_table('public.unregistered')")
