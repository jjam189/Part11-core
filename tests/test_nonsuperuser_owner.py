"""The core installed and run with a non-superuser schema owner, the production arrangement
(README, deployment requirements). Every other test uses a superuser owner for convenience.
"""

from __future__ import annotations

import uuid

import psycopg
import pytest

from part11core import apply_migrations, audited_transaction, verify_audit_chain
from part11core.integrity import verify_chain_independently, verify_function_integrity
from part11core.review import verify_controls, verify_deployment, verify_records
from part11core.signatures import record_signatures, sign_record
from tests.conftest import ADMIN_DSN, APP_PASSWORD, APP_ROLE, _dsn_with
from tests.test_signatures import reviewer

OWNER = "part11_test_owner"
OWNER_PASSWORD = "test-only-owner-password"
EVENT_TRIGGERS = [
    ("part11_ddl_start_control", "ddl_command_start", "part11.ddl_start_control()"),
    ("part11_ddl_change_control", "ddl_command_end", "part11.ddl_change_control()"),
    ("part11_ddl_drop_control", "sql_drop", "part11.ddl_drop_control()"),
]


def install_event_triggers(dbname: str) -> None:
    """The one deployment step that needs a superuser (README, deployment requirements)."""
    with psycopg.connect(_dsn_with(dbname=dbname), autocommit=True) as su:
        for name, event, function in EVENT_TRIGGERS:
            su.execute(f"CREATE EVENT TRIGGER {name} ON {event} EXECUTE FUNCTION {function}")
            su.execute(f"ALTER EVENT TRIGGER {name} ENABLE ALWAYS")


@pytest.fixture()
def installed():
    """A database owned by a non-superuser role, migrated by that role."""
    dbname = f"part11_owner_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as su:
        su.execute(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + OWNER + "') THEN "
            f"CREATE ROLE {OWNER} LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD '{OWNER_PASSWORD}'; "
            "END IF; END $$")
        su.execute(f'CREATE DATABASE "{dbname}" OWNER {OWNER}')
    try:
        with psycopg.connect(_dsn_with(dbname=dbname, user=OWNER, password=OWNER_PASSWORD)) as own:
            apply_migrations(own)
        yield dbname
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as su:
            su.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')


def connect_owner(dbname):
    return psycopg.connect(_dsn_with(dbname=dbname, user=OWNER, password=OWNER_PASSWORD), autocommit=True)


def connect_app(dbname):
    return psycopg.connect(_dsn_with(dbname=dbname, user=APP_ROLE, password=APP_PASSWORD), autocommit=True)


def all_checks(app):
    return {"chain": verify_audit_chain(app), "independent": verify_chain_independently(app),
            "records": verify_records(app), "controls": verify_controls(app),
            "functions": verify_function_integrity(app)}


@pytest.mark.req("CORE-SYS-008", "CORE-SYS-011")
def test_non_superuser_install_reports_missing_change_control_until_a_superuser_adds_it(installed):
    with connect_app(installed) as app:
        missing = {p.object_name for p in verify_controls(app) if "is not installed" in p.problem}
        assert missing == {name for name, _, _ in EVENT_TRIGGERS}
        assert not any("superuser" in w.warning for w in verify_deployment(app))
    install_event_triggers(installed)
    with connect_app(installed) as app:
        assert not any(all_checks(app).values())


@pytest.fixture()
def in_use(installed):
    install_event_triggers(installed)
    with connect_owner(installed) as own:
        own.execute("CREATE TABLE public.em (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), cfu int NOT NULL"
                    " CHECK (cfu >= 0), version int NOT NULL DEFAULT 1, is_deleted boolean NOT NULL DEFAULT false)")
        with audited_transaction(own, "dba@client.example", reason="CC-50: register the EM table"):
            own.execute("SELECT part11.register_table('public.em')")
    with connect_app(installed) as app:
        with audited_transaction(app, "lab.tech@client.example"):
            rid = str(app.execute("INSERT INTO em (cfu) VALUES (3) RETURNING id").fetchone()[0])
        sign_record(app, reviewer(), "public.em", rid, 1, "REVIEWED")
    return installed, rid


@pytest.mark.req("CORE-SYS-008", "CORE-AUD-004", "CORE-REC-004")
@pytest.mark.parametrize("sql", [
    "ALTER TABLE part11.signature DISABLE TRIGGER signature_insert_guard",
    "ALTER TABLE public.em DISABLE TRIGGER part11_no_delete",
    "UPDATE part11.audit_log SET actor = 'x'",
    "DELETE FROM public.em",
    "ALTER EVENT TRIGGER part11_ddl_change_control DISABLE",
    "DROP EVENT TRIGGER part11_ddl_drop_control",
    "SET session_replication_role = replica",
    "UPDATE part11.setting SET value = '3600' WHERE key = 'signature_reauth_seconds'",
    "DROP INDEX public.em_pkey",
    "ALTER TABLE public.em DROP CONSTRAINT em_cfu_check",
    "CREATE INDEX CONCURRENTLY em_cfu ON public.em (cfu)",
])
def test_non_superuser_owner_cannot_weaken_controls_without_attribution(in_use, sql):
    dbname, _ = in_use
    with connect_owner(dbname) as own:
        with pytest.raises(psycopg.Error):
            own.execute(sql)
    with connect_app(dbname) as app:
        assert not any(all_checks(app).values())


def test_known_limit_owner_can_write_a_consistent_signature_with_ordinary_writes(in_use):
    """Characterizes the documented known limit (REQUIREMENTS, Known limits): the schema owner
    can attribute its own writes to anyone and, by mimicking the signing function exactly, add
    a signature that every in-database check accepts. The deployment requirements (NOLOGIN
    owner, audited break-glass access, database audit logging shipped off the server) are the
    controls for this; no check inside the database can be."""
    dbname, rid = in_use
    with connect_owner(dbname) as own:
        with own.transaction():
            own.execute("SET LOCAL TimeZone = 'UTC'; SET LOCAL DateStyle = 'ISO, YMD';"
                        " SET LOCAL IntervalStyle = 'postgres'; SET LOCAL extra_float_digits = 3")
            own.execute("SELECT set_config('part11.actor', 'victim-oid', true),"
                        " set_config('part11.reason', 'Electronic signature: APPROVED', true),"
                        " set_config('part11.txid', txid_current()::text, true),"
                        " set_config('part11.signing', txid_current()::text, true)")
            sid = own.execute(
                "INSERT INTO part11.signature (table_name, record_id, record_version, content_hash,"
                " signer_actor, signer_name, signer_username, meaning, signed_at, auth_time)"
                " SELECT 'public.em', %s, 1, part11.content_hash(to_jsonb(e)), 'victim-oid', 'Victim Person',"
                " 'victim', 'APPROVED', clock_timestamp(), date_trunc('second', clock_timestamp())"
                " FROM public.em e WHERE id::text = %s RETURNING id", (rid, rid)).fetchone()[0]
            own.execute("SELECT part11.write_audit('public.em', %s, 'SIGN', 1, 'null'::jsonb,"
                        " (SELECT to_jsonb(s) FROM part11.signature s WHERE id = %s))", (rid, sid))
    with connect_app(dbname) as app:
        forged = [s for s in record_signatures(app, "public.em", rid) if s.signer_actor == "victim-oid"]
        assert forged and forged[0].verified
        assert not any(all_checks(app).values())
