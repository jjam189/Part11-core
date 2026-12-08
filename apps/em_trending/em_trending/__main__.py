"""Command line for the EM trending demo.

    python -m em_trending setup --admin-dsn "host=localhost user=postgres password=..."
    python -m em_trending serve --dsn "host=localhost dbname=em_demo user=em_demo_app password=em-demo-only"
    python -m em_trending scenario --admin-dsn "..." --out run.json

setup creates the database, installs the core and the EM tables, and loads three months of
results as the demo technician. The corridor air result of 24 November is left as mistyped
(410 CFU) so you can correct it yourself in the app.
"""

from __future__ import annotations

import argparse
import sys

import psycopg

from . import scenario, seed, store
from .demo_idp import DEMO_ACCOUNTS, DemoIdentityProvider


def setup(admin_dsn: str, database: str) -> str:
    owner_dsn = scenario.create_database(admin_dsn, database)
    with psycopg.connect(owner_dsn) as owner:
        store.install(owner, actor="dba@suite2.example")
    idp = DemoIdentityProvider()
    validator = idp.validator()
    tech, _reviewer, approver = (validator.validate(idp.issue(a)) for a in DEMO_ACCOUNTS)
    app_dsn = scenario._dsn(owner_dsn, user=scenario.APP_LOGIN, password=scenario.APP_PASSWORD)
    with psycopg.connect(app_dsn) as conn:
        store.load_reference_data(conn, approver.actor)
        sessions, typo = seed.generate()
        for session in sessions:
            store.add_results(conn, tech, session)
        store.add_results(conn, tech, [typo])
    return app_dsn


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="em_trending")
    sub = parser.add_subparsers(dest="command", required=True)
    p_setup = sub.add_parser("setup", help="create and load the demo database")
    p_setup.add_argument("--admin-dsn", required=True)
    p_setup.add_argument("--database", default="em_demo")
    p_setup.add_argument("--if-missing", action="store_true", help="do nothing if the database already exists")
    p_serve = sub.add_parser("serve", help="run the web app")
    p_serve.add_argument("--dsn", required=True, help="connection string for the application login role")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_scn = sub.add_parser("scenario", help="run the scripted demonstration and save what happened")
    p_scn.add_argument("--admin-dsn", required=True)
    p_scn.add_argument("--database", default="em_scenario")
    p_scn.add_argument("--out", default="em_demo_run.json")
    args = parser.parse_args(argv)

    if args.command == "setup":
        if args.if_missing:
            with psycopg.connect(args.admin_dsn, autocommit=True) as admin:
                if admin.execute("SELECT 1 FROM pg_database WHERE datname = %s", (args.database,)).fetchone():
                    print(f"Database {args.database} already exists; leaving it as it is.")
                    return
        app_dsn = setup(args.admin_dsn, args.database)
        print("Demo database ready. Start the app with:")
        print(f'  python -m em_trending serve --dsn "{app_dsn}"')
    elif args.command == "serve":
        import uvicorn

        from .web import create_app
        uvicorn.run(create_app(args.dsn), host=args.host, port=args.port)
    else:
        sys.argv = ["scenario", "--admin-dsn", args.admin_dsn, "--database", args.database, "--out", args.out]
        scenario.main()


if __name__ == "__main__":
    main()
