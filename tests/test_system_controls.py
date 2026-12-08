"""System-level controls: configuration auditing, migration integrity, privileged code hardening."""

from __future__ import annotations

import psycopg
import pytest

from part11core import MigrationIntegrityError, apply_migrations, audited_transaction, verify_audit_chain

ADMIN = "qa.admin@client.example"


@pytest.mark.req("CORE-AUD-008")
def test_configuration_change_requires_attribution_and_reason(owner_conn):
    with pytest.raises(psycopg.Error, match="no user is attributed"):
        with owner_conn.transaction():
            owner_conn.execute("UPDATE part11.setting SET value = '600' WHERE key = 'signature_reauth_seconds'")
    with pytest.raises(psycopg.Error, match="reason for change is required"):
        with audited_transaction(owner_conn, ADMIN):
            owner_conn.execute("UPDATE part11.setting SET value = '600' WHERE key = 'signature_reauth_seconds'")


@pytest.mark.req("CORE-AUD-008")
def test_configuration_changes_are_audited(owner_conn, app_conn):
    with audited_transaction(owner_conn, ADMIN, reason="CC-2026-014: extend window per QA"):
        owner_conn.execute("UPDATE part11.setting SET value = '600' WHERE key = 'signature_reauth_seconds'")
        owner_conn.execute("INSERT INTO part11.signature_meaning VALUES ('WITNESSED', 'Witnessed')")
    rows = app_conn.execute(
        "SELECT table_name, record_id, actor, reason, old_data ->> 'value', new_data ->> 'value'"
        " FROM part11.audit_log WHERE action = 'CONFIG' AND actor = %s ORDER BY id", (ADMIN,)
    ).fetchall()
    assert rows[0] == (
        "part11.setting", "signature_reauth_seconds", ADMIN,
        "CC-2026-014: extend window per QA", "300", "600",
    )
    assert rows[1][:2] == ("part11.signature_meaning", "WITNESSED")
    assert verify_audit_chain(app_conn) == []


@pytest.mark.req("CORE-AUD-008")
def test_application_role_cannot_change_configuration(app_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with audited_transaction(app_conn, ADMIN, reason="attempt"):
            app_conn.execute("UPDATE part11.setting SET value = '99999'")


@pytest.mark.req("CORE-SYS-001")
def test_reapplying_migrations_is_a_no_op(database):
    from tests.conftest import _dsn_with

    with psycopg.connect(_dsn_with(dbname=database)) as owner:
        assert apply_migrations(owner) == []


@pytest.mark.req("CORE-SYS-001")
def test_altered_migration_is_detected(database):
    from tests.conftest import _dsn_with

    from tests.conftest import bypass_controls

    with psycopg.connect(_dsn_with(dbname=database), autocommit=True) as owner:
        with pytest.raises(psycopg.Error, match="append-only"):
            owner.execute("UPDATE part11.schema_migration SET sha256 = 'x'")
        bypass_controls(owner, ["part11.schema_migration"],
                        "UPDATE part11.schema_migration SET sha256 = 'tampered' WHERE name = '001_audit_core.sql'")
    with psycopg.connect(_dsn_with(dbname=database)) as owner:
        with pytest.raises(MigrationIntegrityError, match="001_audit_core.sql"):
            apply_migrations(owner)


@pytest.mark.req("CORE-SYS-002")
def test_privileged_functions_are_hardened(owner_conn):
    """Every SECURITY DEFINER function pins its search_path with pg_temp last and is not
    executable by PUBLIC, so no user can hijack it with objects of their own."""
    rows = owner_conn.execute(
        "SELECT p.proname, p.proconfig, has_function_privilege('public', p.oid, 'EXECUTE')"
        " FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = 'part11' AND p.prosecdef ORDER BY p.proname"
    ).fetchall()
    assert len(rows) >= 7
    for name, config, public_exec in rows:
        search_path = next((c for c in (config or []) if c.startswith("search_path=")), None)
        assert search_path is not None, f"{name} has no pinned search_path"
        assert search_path.replace(" ", "").endswith(",pg_temp"), f"{name}: {search_path}"
        assert public_exec is False, f"{name} is executable by PUBLIC"


@pytest.mark.req("CORE-SYS-002")
def test_application_role_cannot_create_objects_in_core_schema(app_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app_conn.transaction():
            app_conn.execute("CREATE TABLE part11.audit_log_shadow (id int)")
