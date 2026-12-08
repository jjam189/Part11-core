"""Root conftest: requirement traceability output (--trace-out).

The trace file is validation evidence, so it records what produced it and what ran: package
version (as imported and as installed) and location, git commit and tree state, Python,
PostgreSQL, platform, dependency versions, the pytest arguments, how many tests were
collected, deselected, run and untagged, and the exit status. It records the worst outcome
of every phase of each test (a test that passes but fails during cleanup is recorded as
failed), and a "not run" row for every requirement in REQUIREMENTS.md that no executed test
covered, so a partial run cannot pass for a full one.
"""

from __future__ import annotations

import csv
import os
import platform
import subprocess
from datetime import datetime, timezone

import pytest

_RANK = {"passed": 0, "skipped": 1, "failed": 2}
_outcomes: dict[str, str] = {}
_requirements: dict[str, list[str]] = {}
_counts = {"collected": 0, "deselected": 0, "run": 0, "untagged_run": 0}
_untagged: set[str] = set()


def pytest_collection_modifyitems(session, config, items):
    _counts["collected"] = len(items)


def pytest_deselected(items):
    _counts["deselected"] += len(items)


def pytest_addoption(parser):
    parser.addoption("--trace-out", default=None, help="write requirement trace CSV here")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    ids = [req for marker in item.iter_markers(name="req") for req in marker.args]
    if report.when == "call":
        _counts["run"] += 1
        if not ids:
            _untagged.add(item.nodeid)
    # Tests without a requirement tag (characterizations of known limits, documentation and
    # trace checks) are listed under "(no requirement)", so the trace shows every test that ran
    _requirements[item.nodeid] = ids or ["(no requirement)"]
    previous = _outcomes.get(item.nodeid, "passed")
    current = report.outcome if report.when == "call" or report.outcome != "passed" else "passed"
    _outcomes[item.nodeid] = max(previous, current, key=_RANK.__getitem__)


def _environment(session, exitstatus) -> list[tuple[str, str]]:
    def git(*args: str) -> str | None:
        """Command output (possibly empty), or None if git could not run here."""
        try:
            done = subprocess.run(["git", *args], capture_output=True, text=True, timeout=5,
                                  cwd=os.path.dirname(__file__))
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout.strip() if done.returncode == 0 else None

    try:
        import psycopg

        from tests.conftest import ADMIN_DSN

        with psycopg.connect(ADMIN_DSN) as conn:
            server = conn.execute("SHOW server_version").fetchone()[0]
    except Exception as exc:  # evidence of what failed is better than no line at all
        server = f"unavailable ({type(exc).__name__})"

    import part11core
    from part11core import __version__

    from importlib.metadata import PackageNotFoundError, version

    def dist(name: str) -> str:
        try:
            return version(name)
        except PackageNotFoundError:
            return "not installed"

    dirty = git("status", "--porcelain")
    return [
        ("generated_at_utc", datetime.now(timezone.utc).isoformat(timespec="seconds")),
        ("part11core_version", __version__),
        ("part11core_installed_metadata_version", dist("part11core")),
        ("part11core_imported_from", os.path.dirname(part11core.__file__)),
        ("git_commit", git("rev-parse", "HEAD") or "unknown"),
        ("git_tree_clean", "unknown" if dirty is None else ("yes" if dirty == "" else "no")),
        ("python", platform.python_version()),
        ("postgresql", server),
        ("platform", platform.platform()),
        ("dependencies", ", ".join(f"{d} {dist(d)}" for d in
                                   ("psycopg", "PyJWT", "cryptography", "fastapi", "pytest"))),
        ("pytest_args", " ".join(session.config.invocation_params.args) or "(none)"),
        ("tests_collected", str(_counts["collected"])),
        ("tests_deselected", str(_counts["deselected"])),
        ("tests_run", str(_counts["run"])),
        ("tests_run_without_requirement_tag", str(len(_untagged))),
        ("exit_status", str(int(exitstatus))),
    ]


def _documented_requirements() -> list[str]:
    import re

    path = os.path.join(os.path.dirname(__file__), "REQUIREMENTS.md")
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return []
    return sorted(set(re.findall(r"^\| (CORE-[A-Z]+-\d{3}) \|", text, re.M)))


def pytest_sessionfinish(session, exitstatus):
    path = session.config.getoption("--trace-out")
    if not path:
        return
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        for key, value in _environment(session, exitstatus):
            writer.writerow([f"# {key}", value])
        writer.writerow(["requirement", "test", "result"])
        rows = sorted((req, nodeid, _outcomes[nodeid]) for nodeid, reqs in _requirements.items() for req in reqs)
        covered = {req for req, _, _ in rows}
        rows += [(req, "(no test run)", "not run") for req in _documented_requirements() if req not in covered]
        for row in sorted(rows):
            writer.writerow(row)
