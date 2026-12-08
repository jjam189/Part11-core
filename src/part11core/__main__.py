"""Command-line verification and anchoring (CORE-SYS-009).

    python -m part11core verify --dsn "..." [--anchors anchors.jsonl]
    python -m part11core anchor --dsn "..." --anchors anchors.jsonl

``verify`` runs every integrity check and prints a JSON report. Exit status: 0 when every
check is clean, 1 when any check reports a problem, 2 when a check could not run. Schedule it
(for example hourly) under an identity that can only read, and alert on any non-zero status.

``anchor`` appends the current chain head to the anchor store. In production, run it on a
schedule from a job whose identity can write to the write-once anchor store but holds no
database administration rights.

The DSN may also come from the PART11_DSN environment variable.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone

import psycopg

from part11core.anchors import JsonlAnchorStore, create_anchor, verify_anchors
from part11core.api import check_dsn_security, connect
from part11core.db import verify_audit_chain
from part11core.integrity import verify_chain_independently, verify_function_integrity, verify_migration_ledger
from part11core.review import verify_controls, verify_deployment, verify_records


def _checks(anchor_path: str | None) -> list[tuple[str, Callable[[psycopg.Connection], list]]]:
    checks: list[tuple[str, Callable[[psycopg.Connection], list]]] = [
        ("audit_chain", verify_audit_chain),
        ("audit_chain_independent", verify_chain_independently),
        ("records", verify_records),
        ("controls", verify_controls),
        ("function_integrity", verify_function_integrity),
        ("migration_ledger", verify_migration_ledger),
    ]
    if anchor_path:
        store = JsonlAnchorStore(anchor_path)

        def anchors(conn):
            loaded = store.load()
            if not loaded:
                # Anchoring is configured, so a missing or emptied store is itself a finding
                raise RuntimeError(f"anchor store {anchor_path!r} is missing or empty")
            return verify_anchors(conn, loaded, recompute=False)  # chain is checked separately

        checks.append(("anchors", anchors))
    return checks


def _jsonable(item):
    return asdict(item) if is_dataclass(item) else item


DEFAULT_LOCK_TIMEOUT = "30s"
DEFAULT_STATEMENT_TIMEOUT = "15min"
DEFAULT_DEADLINE = "60min"
# Client-side bounds, so a stalled network or proxy cannot leave a run waiting forever
CONNECTION_OPTIONS = {"connect_timeout": 10, "keepalives": 1, "keepalives_idle": 30,
                      "keepalives_interval": 10, "keepalives_count": 3, "tcp_user_timeout": 60000}
_DURATION = re.compile(r"^(\d+)\s*(ms|s|min|h)?$")


def duration_seconds(text: str) -> float:
    """Seconds in a duration written as PostgreSQL accepts it: 500ms, 30s, 15min, 1h, or 30."""
    match = _DURATION.match(text.strip())
    if not match or int(match.group(1)) <= 0:
        raise ValueError(f"invalid duration {text!r}: use a positive number with ms, s, min or h")
    return int(match.group(1)) * {"ms": 0.001, "s": 1, None: 1, "min": 60, "h": 3600}[match.group(2)]


class DeadlineExceeded(BaseException):
    """The whole run took longer than its deadline (a BaseException, so no check absorbs it)."""


def run_verify(dsn: str, anchor_path: str | None, lock_timeout: str = DEFAULT_LOCK_TIMEOUT,
               statement_timeout: str = DEFAULT_STATEMENT_TIMEOUT) -> tuple[int, dict]:
    report: dict = {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "checks": {}}
    status = 0
    if not anchor_path:
        report["warnings"] = ["no anchor store given: rewrites of history by a database superuser cannot be detected"]
    try:
        conn = connect(dsn, autocommit=True, **CONNECTION_OPTIONS)
    except (psycopg.Error, ValueError) as exc:
        report["ok"] = False
        report["error"] = f"cannot connect: {type(exc).__name__}: {exc}"
        return 2, report
    try:
        try:
            conn.execute("SET default_transaction_read_only = on")
            # Verification needs READ COMMITTED, whatever the database default; and a lock held
            # by someone else, or a stuck query, ends the run with exit 2 instead of hanging it
            conn.execute("SET default_transaction_isolation = 'read committed'")
            conn.execute("SELECT set_config('lock_timeout', %s, false), set_config('statement_timeout', %s, false)",
                         (lock_timeout, statement_timeout))
        except psycopg.Error as exc:     # for example an invalid timeout: the checks cannot run
            report["ok"] = False
            report["error"] = f"cannot prepare the session: {type(exc).__name__}: {exc}"
            return 2, report
        # Deployment hardening is advisory: reported, but it does not change the exit status
        try:
            report["deployment"] = [_jsonable(w) for w in verify_deployment(conn)]
        except Exception as exc:
            report["deployment"] = [f"could not check deployment: {type(exc).__name__}: {exc}"]
        for name, check in _checks(anchor_path):
            try:
                problems = check(conn)
                report["checks"][name] = {"ok": not problems, "problems": [_jsonable(p) for p in problems]}
                if problems:
                    status = max(status, 1)
            except Exception as exc:  # a check that cannot run is itself a finding
                report["checks"][name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                status = 2
    except DeadlineExceeded:
        # The connection may be stalled, so it is left for the process to close
        report["ok"] = False
        report["error"] = "the run did not finish within its deadline"
        return 2, report
    conn.close()
    report["ok"] = status == 0
    return status, report


def run_anchor(dsn: str, anchor_path: str) -> tuple[int, dict]:
    try:
        with connect(dsn, autocommit=True) as conn:
            anchor = create_anchor(conn, JsonlAnchorStore(anchor_path))
    except (psycopg.Error, ValueError, OSError) as exc:
        return 2, {"ok": False, "error": f"cannot anchor: {type(exc).__name__}: {exc}"}
    return 0, {"ok": True, "anchored": _jsonable(anchor) if anchor else None}


def _with_deadline(seconds: float, run: Callable[[], tuple[int, dict]]) -> tuple[int, dict]:
    """Run with a wall-clock deadline. The alarm needs the main thread; elsewhere (for example
    when called from a test thread) only the server-side and connection timeouts apply."""
    if threading.current_thread() is not threading.main_thread():
        return run()

    def expire(signum, frame):
        raise DeadlineExceeded()

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return run()
    except DeadlineExceeded:         # for example while still connecting
        return 2, {"ok": False, "error": "the run did not finish within its deadline"}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m part11core", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("verify", "anchor"):
        p = sub.add_parser(name)
        p.add_argument("--dsn", default=os.environ.get("PART11_DSN"))
        p.add_argument("--anchors", required=(name == "anchor"))
        if name == "verify":
            p.add_argument("--lock-timeout", default=DEFAULT_LOCK_TIMEOUT)
            p.add_argument("--statement-timeout", default=DEFAULT_STATEMENT_TIMEOUT)
            p.add_argument("--deadline", default=DEFAULT_DEADLINE,
                           help="end the whole run with exit 2 after this long (default 60min)")
    args = parser.parse_args(argv)
    if not args.dsn:
        parser.error("a DSN is required (--dsn or PART11_DSN)")
    if args.command == "verify":
        try:
            for value in (args.lock_timeout, args.statement_timeout):
                duration_seconds(value)
            deadline = duration_seconds(args.deadline)
        except ValueError as exc:      # an option that cannot be used: the checks cannot run
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 2
    try:
        check_dsn_security(args.dsn)
    except (ValueError, psycopg.Error) as exc:  # a refused connection is a check that could not run: exit 2
        print(json.dumps({"ok": False, "error": f"refused: {exc}"}, indent=2))
        return 2

    if args.command == "verify":
        status, report = _with_deadline(deadline, lambda: run_verify(
            args.dsn, args.anchors, args.lock_timeout, args.statement_timeout))
    else:
        status, report = run_anchor(args.dsn, args.anchors)
    print(json.dumps(report, indent=2, default=str))
    return status


if __name__ == "__main__":
    sys.exit(main())
