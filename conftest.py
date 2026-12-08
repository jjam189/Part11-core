"""Root conftest: requirement traceability output (--trace-out).

The trace file is validation evidence, so it records what produced it (package version, git
commit, Python, PostgreSQL, UTC time) and the worst outcome of every phase of each test:
a test that passes but fails during cleanup is recorded as failed.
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


def pytest_addoption(parser):
    parser.addoption("--trace-out", default=None, help="write requirement trace CSV here")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    ids = [req for marker in item.iter_markers(name="req") for req in marker.args]
    if not ids:
        return
    _requirements[item.nodeid] = ids
    previous = _outcomes.get(item.nodeid, "passed")
    current = report.outcome if report.when == "call" or report.outcome != "passed" else "passed"
    _outcomes[item.nodeid] = max(previous, current, key=_RANK.__getitem__)


def _environment() -> list[tuple[str, str]]:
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
        ("git_commit", git("rev-parse", "HEAD") or "unknown"),
        ("git_tree_clean", "unknown" if dirty is None else ("yes" if dirty == "" else "no")),
        ("python", platform.python_version()),
        ("postgresql", server),
        ("platform", platform.platform()),
        ("dependencies", ", ".join(f"{d} {dist(d)}" for d in
                                   ("psycopg", "PyJWT", "cryptography", "fastapi", "pytest"))),
    ]


def pytest_sessionfinish(session, exitstatus):
    path = session.config.getoption("--trace-out")
    if not path:
        return
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        for key, value in _environment():
            writer.writerow([f"# {key}", value])
        writer.writerow(["requirement", "test", "result"])
        rows = sorted((req, nodeid, _outcomes[nodeid]) for nodeid, reqs in _requirements.items() for req in reqs)
        for row in rows:
            writer.writerow(row)
