"""Command-line verification and anchoring (CORE-SYS-009)."""

from __future__ import annotations

import json

import pytest

from part11core.__main__ import main
from tests.conftest import APP_PASSWORD, APP_ROLE, _dsn_with, bypass_controls
from tests.test_signatures import new_record


def run(capsys, *argv):
    status = main(list(argv))
    return status, json.loads(capsys.readouterr().out)


@pytest.mark.req("CORE-SYS-009")
def test_verify_reports_clean_system(database, app_conn, capsys, tmp_path):
    new_record(app_conn)
    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)
    anchors = str(tmp_path / "anchors.jsonl")
    status, out = run(capsys, "anchor", "--dsn", dsn, "--anchors", anchors)
    assert status == 0 and out["anchored"]["entry_id"] > 0
    status, report = run(capsys, "verify", "--dsn", dsn, "--anchors", anchors)
    assert status == 0 and report["ok"] is True
    assert set(report["checks"]) == {"audit_chain", "audit_chain_independent", "records", "controls",
                                     "function_integrity", "anchors"}


@pytest.mark.req("CORE-SYS-009")
def test_verify_exits_nonzero_and_names_the_problem(database, app_conn, owner_conn, capsys):
    new_record(app_conn)
    bypass_controls(owner_conn, ["public.em_result"], "UPDATE em_result SET cfu = 42")
    status, report = run(capsys, "verify", "--dsn", _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD))
    assert status == 1 and report["ok"] is False
    assert report["checks"]["records"]["ok"] is False
    assert "differs" in report["checks"]["records"]["problems"][0]["problem"]


@pytest.mark.req("CORE-SYS-009")
def test_verify_reports_a_check_that_cannot_run(database, app_conn, owner_conn, capsys):
    owner_conn.execute("REVOKE EXECUTE ON FUNCTION part11.verify_records() FROM part11_app")
    status, report = run(capsys, "verify", "--dsn", _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD))
    assert status == 2 and "error" in report["checks"]["records"]


@pytest.mark.req("CORE-SYS-009", "CORE-SYS-007")
def test_cli_refuses_unencrypted_remote_database():
    with pytest.raises(ValueError, match="sslmode"):
        main(["verify", "--dsn", "host=db.client.internal dbname=x"])
