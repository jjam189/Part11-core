"""Test fixtures.

Each test gets a fresh database with the migrations applied and an example regulated
table. Application-level actions run as a non-owner login role that is a member of
part11_app, so privilege controls are tested as they will run in production.

Set PART11_TEST_DSN to point at a PostgreSQL server where the user can create databases
and roles (default: local socket in /tmp on port 5433, user postgres).

Run with ``--trace-out traceability.csv`` to write a requirement-to-test trace file.
"""

from __future__ import annotations

import os
import uuid

import psycopg
import pytest

from part11core import apply_migrations

ADMIN_DSN = os.environ.get("PART11_TEST_DSN", "host=/tmp port=5433 user=postgres dbname=postgres")
APP_ROLE = "part11_test_app"
APP_PASSWORD = "test-only-password"

EXAMPLE_TABLE = """
CREATE TABLE public.em_result (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    location    text NOT NULL,
    cfu         integer NOT NULL CHECK (cfu >= 0),
    version     integer NOT NULL DEFAULT 1,
    is_deleted  boolean NOT NULL DEFAULT false
);
SELECT part11.register_table('public.em_result');
"""


def _dsn_with(**overrides: str) -> str:
    params = psycopg.conninfo.conninfo_to_dict(ADMIN_DSN)
    params.update(overrides)
    return psycopg.conninfo.make_conninfo(**params)


@pytest.fixture(scope="session", autouse=True)
def app_login_role():
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(
            "DO $$ BEGIN "
            f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN "
            f"CREATE ROLE {APP_ROLE} LOGIN PASSWORD '{APP_PASSWORD}'; END IF; "
            "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'part11_app') THEN "
            "CREATE ROLE part11_app NOLOGIN; END IF; END $$"
        )
        admin.execute(f"GRANT part11_app TO {APP_ROLE}")
    yield


@pytest.fixture()
def database():
    name = f"part11_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        with psycopg.connect(_dsn_with(dbname=name)) as owner:
            apply_migrations(owner)
            owner.execute(EXAMPLE_TABLE)
            owner.commit()
        yield name
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture()
def owner_conn(database):
    """Connection as the schema owner (a superuser in tests). Used only to simulate tampering."""
    with psycopg.connect(_dsn_with(dbname=database), autocommit=True) as conn:
        yield conn


@pytest.fixture()
def app_conn(database):
    """Connection as the application role, the way the app will connect in production."""
    with psycopg.connect(
        _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD), autocommit=True
    ) as conn:
        yield conn


def bypass_controls(owner_conn, tables, sql, params=None):
    """Simulate a database superuser tampering with data: disable the control triggers on
    ``tables``, run ``sql``, and restore the triggers, all in one transaction so the control
    state afterwards looks untouched. Detection must come from the chain, signatures or
    anchors, not from the triggers."""
    with owner_conn.transaction():
        for table in tables:
            owner_conn.execute(f"ALTER TABLE {table} DISABLE TRIGGER USER")
        owner_conn.execute(sql, params)
        for table in tables:
            names = owner_conn.execute(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = %s::regclass AND NOT tgisinternal",
                (table,),
            ).fetchall()
            for (name,) in names:
                owner_conn.execute(f'ALTER TABLE {table} ENABLE ALWAYS TRIGGER "{name}"')
