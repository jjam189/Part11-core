"""Regenerate src/part11core/function_manifest.json and docs/SCHEMA_SNAPSHOT.sql from a clean
install of the migrations.

Run after any migration change, review the diff, and commit it with the migration:
    PART11_ADMIN_DSN="host=/tmp port=5433 user=postgres dbname=postgres" python scripts/build_manifest.py

The test suite fails if the shipped manifest does not match a clean install.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from part11core import __version__, apply_migrations  # noqa: E402
from part11core.integrity import MANIFEST_NAME, function_fingerprints, schema_snapshot  # noqa: E402

ADMIN = os.environ.get("PART11_ADMIN_DSN", "host=/tmp port=5433 user=postgres dbname=postgres")


def main() -> None:
    name = f"part11_manifest_{uuid.uuid4().hex[:8]}"
    params = psycopg.conninfo.conninfo_to_dict(ADMIN)
    with psycopg.connect(ADMIN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        params["dbname"] = name
        with psycopg.connect(psycopg.conninfo.make_conninfo(**params)) as conn:
            apply_migrations(conn)
            prints = function_fingerprints(conn)
            snapshot = schema_snapshot(conn)
    finally:
        with psycopg.connect(ADMIN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    out = Path(__file__).resolve().parents[1] / "src" / "part11core" / MANIFEST_NAME
    out.write_text(json.dumps({"version": __version__, "functions": prints}, indent=2, sort_keys=True) + "\n")
    print(f"wrote {len(prints)} function fingerprints to {out}")
    snap = Path(__file__).resolve().parents[1] / "docs" / "SCHEMA_SNAPSHOT.sql"
    snap.write_text(snapshot)
    print(f"wrote the schema snapshot to {snap}")


if __name__ == "__main__":
    main()
