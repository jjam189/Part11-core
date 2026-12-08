"""Tests for the EM trending demo: the trend rules on their own, and the web app driven
through HTTP against a real database with the Part 11 core installed."""

from __future__ import annotations

import re
import uuid
from datetime import date, datetime, timedelta, timezone

import psycopg
import pytest
from fastapi.testclient import TestClient

from em_trending import scenario, seed, store, summary, trends
from em_trending.__main__ import setup
from em_trending.demo_idp import DEMO_ACCOUNTS, DemoIdentityProvider
from em_trending.trends import Reading, classify
from em_trending.web import create_app

ADMIN_DSN = __import__("os").environ.get("PART11_TEST_DSN", "host=/tmp port=5433 user=postgres dbname=postgres")
TECH, REVIEWER, APPROVER = DEMO_ACCOUNTS
UTC = timezone.utc


# ------------------------------------------------------------------ trend rules (no database)

def reading(loc="B-1", day=1, cfu=0, organism=None, grade="B", room="R1", alert=3, action=5, month=11):
    return Reading(uuid.uuid4().hex, loc, room, grade, "Contact plate",
                   datetime(2026, month, day, 12, tzinfo=UTC), cfu, organism, alert, action)


def test_classify_uses_strictly_above():
    assert classify(3, 3, 5) == "ok"
    assert classify(4, 3, 5) == "alert"
    assert classify(5, 3, 5) == "alert"
    assert classify(6, 3, 5) == "action"
    assert classify(1, 0, 0) == "action"     # Grade A: any growth is an action excursion
    assert classify(0, 0, 0) == "ok"


def test_consecutive_excursions_need_an_unbroken_run():
    rows = [reading(day=1, cfu=4), reading(day=3, cfu=0), reading(day=5, cfu=4), reading(day=7, cfu=6),
            reading(day=9, cfu=1)]
    flags = trends.consecutive_excursions(rows)
    assert len(flags) == 1 and len(flags[0].result_ids) == 2


def test_increasing_excursions_compare_with_the_two_months_before():
    rows = [reading(month=10, day=d, cfu=4) for d in (1, 8)]
    rows += [reading(month=11, day=d, cfu=4) for d in (1, 8, 15)]
    flags = trends.increasing_excursions(rows, date(2026, 11, 1))
    assert len(flags) == 1 and "up from 0 in September and 2 in October" in flags[0].detail
    rows.append(reading(month=10, day=15, cfu=4))      # October now equals November: no flag
    assert trends.increasing_excursions(rows, date(2026, 11, 1)) == []


def test_organism_spread_counts_only_excursions():
    common = [reading(loc=f"L{i}", day=i, cfu=1, organism="Micrococcus luteus") for i in range(1, 6)]
    assert trends.organism_spread(common) == []
    spread = [reading(loc=f"L{i}", day=i, cfu=4, organism="Micrococcus luteus") for i in range(1, 4)]
    assert len(trends.organism_spread(spread)) == 1


def test_objectionable_organisms_only_in_grade_a_and_b():
    rows = [reading(grade="B", cfu=1, organism="Bacillus cereus"),
            reading(grade="C", cfu=1, organism="Bacillus cereus"),
            reading(grade="A", cfu=1, organism="Aspergillus niger", alert=0, action=0)]
    assert [f.location_ids for f in trends.objectionable_organisms(rows)] == [("B-1",), ("B-1",)]


def test_seed_background_never_makes_an_excursion():
    sessions, typo = seed.generate()
    planted = {(loc, d) for loc, d in seed.PLANTED}
    limits = {(g, t): (a, x) for g, t, a, x in store.LIMITS}
    grade_of = {l[0]: (l[2], l[3]) for l in store.LOCATIONS}
    for session in sessions:
        for r in session:
            if (r.location_id, r.sampled_at.date()) in planted:
                continue
            alert, action = limits[grade_of[r.location_id]]
            assert classify(r.cfu, alert, action) == "ok", r
    assert typo.cfu == 410


# ------------------------------------------------------------------ the app, over HTTP

@pytest.fixture(scope="module")
def demo():
    name = f"em_app_test_{uuid.uuid4().hex[:10]}"
    app_dsn = setup(ADMIN_DSN, name)
    idp = DemoIdentityProvider()
    yield app_dsn, idp, name
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture()
def client(demo):
    app_dsn, idp, _ = demo
    return TestClient(create_app(app_dsn, idp), follow_redirects=False)


def csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def sign_in(client, account, password=None):
    page = client.get("/login")
    r = client.post("/login", data={"username": account.username, "password": password or account.password,
                                    "next": "/", "csrf": csrf(page.text)})
    return r


def typo_id(demo) -> str:
    app_dsn = demo[0]
    with psycopg.connect(app_dsn, autocommit=True) as conn:
        return conn.execute("SELECT id::text FROM em_result WHERE location_id = 'D-203-AIR' "
                            "AND sampled_at::date = '2026-11-24'").fetchone()[0]


def test_pages_need_sign_in(client):
    r = client.get("/month/2026-11")
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_wrong_password_is_refused(client):
    r = sign_in(client, TECH, password="wrong")
    assert r.status_code == 401 and "not correct" in r.text


def test_dashboard_shows_the_planted_story(client):
    assert sign_in(client, TECH).status_code == 303
    page = client.get("/month/2026-11")
    assert page.status_code == 200
    assert "Increasing excursions" in page.text and "Bacillus cereus" in page.text
    assert page.text.count('class="trend"') == len(store.LOCATIONS)
    assert "script-src 'none'" in page.headers["content-security-policy"]


def test_post_without_csrf_token_is_refused(client, demo):
    sign_in(client, TECH)
    r = client.post(f"/results/{typo_id(demo)}/correct",
                    data={"cfu": "41", "version": "1", "reason": "Transcription error, worksheet shows 41"})
    assert r.status_code == 403


def test_correction_needs_a_reason_and_is_kept_in_history(client, demo):
    sign_in(client, TECH)
    rid = typo_id(demo)
    page = client.get(f"/results/{rid}")
    assert "410" in page.text and "Action excursion" in page.text
    token = csrf(page.text)
    refused = client.post(f"/results/{rid}/correct", data={"cfu": "41", "version": "1", "reason": "", "csrf": token})
    assert refused.status_code == 422 and "reason for change is required" in refused.text
    saved = client.post(f"/results/{rid}/correct", data={
        "cfu": "41", "version": "1", "organism": "Staphylococcus hominis", "csrf": token,
        "reason": "Transcription error: worksheet EM-WS-1124 shows 41 CFU"})
    assert saved.status_code == 200 and "Correction saved" in saved.text
    assert "<del>410</del>" in saved.text and "<ins>41</ins>" in saved.text and "Maria Chen" in saved.text
    stale = client.post(f"/results/{rid}/correct", data={
        "cfu": "40", "version": "1", "csrf": token, "reason": "Second edit made against an old version"})
    assert stale.status_code == 422 and "changed by someone else" in stale.text


def test_technician_cannot_open_verification_or_create_a_review(client):
    sign_in(client, TECH)
    assert client.get("/verify").status_code == 403
    page = client.get("/reviews/2026-10")
    r = client.post("/reviews/2026-10", data={"conclusion": "Not allowed", "csrf": csrf(page.text)})
    assert r.status_code == 403


def test_new_result_is_attributed_to_the_signed_in_user(client, demo):
    sign_in(client, TECH)
    page = client.get("/results/new")
    r = client.post("/results", data={"location_id": "B-201-AIR", "sampled_at": "2026-12-01T10:15",
                                      "sampled_by": "M. Chen", "cfu": "2", "organism": "", "note": "",
                                      "csrf": csrf(page.text)})
    assert r.status_code == 303
    detail = client.get(r.headers["location"])
    assert "Insert" in detail.text and "Maria Chen" in detail.text
    bad = client.post("/results", data={"location_id": "B-201-AIR", "sampled_at": "2026-12-01T10:15",
                                        "sampled_by": "M. Chen", "cfu": "-3", "csrf": csrf(page.text)})
    assert bad.status_code == 422


def test_review_is_created_signed_twice_and_refuses_the_wrong_signer(demo):
    app_dsn, idp, _ = demo
    reviewer = TestClient(create_app(app_dsn, idp), follow_redirects=False)
    sign_in(reviewer, REVIEWER)
    page = reviewer.get("/reviews/2026-09")
    created = reviewer.post("/reviews/2026-09", data={"conclusion": "No excursions; no action needed.",
                                                       "csrf": csrf(page.text)})
    assert created.status_code == 200 and "Review record created" in created.text
    wrong_pw = reviewer.post("/reviews/2026-09/sign", data={"meaning": "REVIEWED", "version": "1",
                                                            "password": "nope", "csrf": csrf(created.text)})
    assert wrong_pw.status_code == 401
    approve = reviewer.post("/reviews/2026-09/sign", data={"meaning": "APPROVED", "version": "1",
                                                           "password": REVIEWER.password, "csrf": csrf(created.text)})
    assert approve.status_code == 409 and "Not signed" in approve.text
    signed = reviewer.post("/reviews/2026-09/sign", data={"meaning": "REVIEWED", "version": "1",
                                                          "password": REVIEWER.password, "csrf": csrf(created.text)})
    assert signed.status_code == 200 and "Electronically signed by Sam Patel" in signed.text

    approver = TestClient(create_app(app_dsn, idp), follow_redirects=False)
    sign_in(approver, APPROVER)
    page = approver.get("/reviews/2026-09")
    approved = approver.post("/reviews/2026-09/sign", data={"meaning": "APPROVED", "version": "1",
                                                            "password": APPROVER.password, "csrf": csrf(page.text)})
    assert approved.status_code == 200 and "Meaning: Approved" in approved.text
    assert approved.text.count("Signature matches its audit entry") == 2


def test_verification_page_is_clean_then_catches_tampering(demo):
    app_dsn, idp, name = demo
    qa = TestClient(create_app(app_dsn, idp), follow_redirects=False)
    sign_in(qa, REVIEWER)
    clean = qa.get("/verify")
    assert clean.status_code == 200 and "✗" not in clean.text
    owner_dsn = scenario._dsn(ADMIN_DSN, dbname=name)
    with psycopg.connect(owner_dsn, autocommit=True) as owner, owner.transaction():
        for trigger in scenario.EVENT_TRIGGERS:
            owner.execute(f"ALTER EVENT TRIGGER {trigger} DISABLE")
        owner.execute("ALTER TABLE em_result DISABLE TRIGGER USER")
        owner.execute("UPDATE em_result SET cfu = 0 WHERE location_id = 'A-201-GLV' AND cfu > 0")
        for (t,) in owner.execute("SELECT tgname FROM pg_trigger WHERE tgrelid = 'em_result'::regclass "
                                  "AND NOT tgisinternal").fetchall():
            owner.execute(f'ALTER TABLE em_result ENABLE ALWAYS TRIGGER "{t}"')
        for trigger in scenario.EVENT_TRIGGERS:
            owner.execute(f"ALTER EVENT TRIGGER {trigger} ENABLE ALWAYS")
    caught = qa.get("/verify")
    assert "record differs from its last audited state" in caught.text


def test_scenario_runs_end_to_end():
    name = f"em_scn_test_{uuid.uuid4().hex[:10]}"
    try:
        result = scenario.run(ADMIN_DSN, name)
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    outcomes = {e["step"]: e["outcome"] for e in result["log"]}
    assert not any(o.startswith("FAILED") or o == "MISSED" for o in outcomes.values()), outcomes
    before, after = result["verification"]
    assert before["clean"] and not after["clean"]
    assert [p["record_id"] for p in after["records"]] == [result["tamper"]["result_id"]]
    assert len(result["review"]["signatures"]) == 2
    assert {f["rule"] for f in result["summary"]["trend_flags"]} == {
        "Consecutive excursions", "Increasing excursions", "Organism at several locations",
        "Objectionable organism in Grade A/B"}
