"""Root conftest: requirement traceability output (--trace-out)."""

from __future__ import annotations

import csv

import pytest

# ---------------------------------------------------------------------------
# Requirement traceability
# ---------------------------------------------------------------------------
def pytest_addoption(parser):
    parser.addoption("--trace-out", default=None, help="write requirement trace CSV here")


_results: list[tuple[str, str, str]] = []


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        for marker in item.iter_markers(name="req"):
            for req_id in marker.args:
                _results.append((req_id, item.nodeid, report.outcome))


def pytest_sessionfinish(session, exitstatus):
    path = session.config.getoption("--trace-out")
    if not path:
        return
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["requirement", "test", "result"])
        for row in sorted(_results):
            writer.writerow(row)
