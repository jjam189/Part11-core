# EM trending (demonstration app on the Part 11 core)

A small environmental monitoring (EM) trending app for a fictional cell therapy cleanroom suite.
It exists to show the Part 11 core doing real work: every result is an audited record, every
correction needs a reason, the monthly trend review is signed electronically with a fresh
password entry, and verification catches a change made behind the application's back.

This is a demonstration build. It is not validated, the identity provider is a stand-in, and all
data, people and document numbers are fictional.

## What it does

- **Results.** Technicians enter plate counts by location. Each location has a grade (A to D) and
  a sample type, which select its alert level and action limit. Action limits follow EU GMP
  Annex 1 (2022), Table 6; alert levels are demonstration values.
- **Trends.** A dashboard per month shows excursions, trend flags and a chart per location over
  three months. The trend rules (`em_trending/trends.py`) flag consecutive excursions, a rise in
  excursions in a room against the two months before, the same organism behind excursions at
  three or more locations, and spore formers or moulds in Grade A or B.
- **Corrections.** Any change to a saved result needs a reason. The database refuses an update
  without one, whatever the web page does, and the result's page shows its full audit trail.
- **Monthly review.** A QA reviewer creates the review record, which stores a snapshot of the
  summary, then signs it as Reviewed. A QA approver signs it as Approved. Each signature asks for
  the password again and shows the 21 CFR 11.50 manifestation (name, date and time, meaning).
- **Verification.** Reviewers and approvers can reconcile every live record with the audit trail,
  check that the database controls are in place, and verify the audit trail's hash chain twice:
  in the database and independently in Python.

## Demo accounts

| Person | Username | Password | Can |
|---|---|---|---|
| Maria Chen, EM Technician | `mchen@suite2.example` | `demo-tech` | Enter and correct results |
| Sam Patel, QA Specialist | `spatel@suite2.example` | `demo-qa` | Correct results, create and sign the review (Reviewed) |
| Alex Romero, QA Manager | `aromero@suite2.example` | `demo-approver` | Sign the review (Approved) |

## Run it

With Docker, from the repository root:

```
docker compose -f apps/em_trending/docker-compose.yml up --build
```

Then open http://localhost:8000. The first start creates the database and loads September to
November 2026. (The compose file has not been run in the build environment, which cannot reach
Docker Hub. The commands below, which it wraps, have been.)

Without Docker, with PostgreSQL 16 running locally:

```
pip install "psycopg[binary]" "pyjwt[crypto]" fastapi uvicorn jinja2
export PYTHONPATH=src:apps/em_trending
python -m em_trending setup --admin-dsn "host=localhost user=postgres password=..."
python -m em_trending serve --dsn "host=localhost dbname=em_demo user=em_demo_app password=em-demo-only"
```

## A five-minute walkthrough

1. Sign in as Maria. November shows an action excursion of 410 CFU in the corridor (D-203-AIR,
   24 November). The plate actually read 41: it is a transcription error.
2. Open that result and correct it to 41 without a reason. The database refuses. Add a reason and
   save: the audit trail now shows 410 struck through, 41, Maria's name and the reason.
3. Sign out and sign in as Sam. Open the November review, write a conclusion and create the
   record. Sign it as Reviewed by re-entering the password.
4. Sign in as Alex and sign it as Approved. Both signatures appear with their manifestations.
5. Open Verify as Sam or Alex. Every check passes. Now change a result directly in the database
   as a superuser with the triggers switched off (see `test_verification_page_is_clean_then_catches_tampering`
   in the tests) and run Verify again: the record is reported as differing from its last audited
   state.

## The scripted scenario

`python -m em_trending scenario --admin-dsn "..." --out run.json` runs the whole story on a fresh
database without the web pages, including the refusals (approving without the Approver role,
signing 15 minutes after login, signing the same version twice) and the tampering, and saves
what happened as JSON.

## Tests

```
python -m pytest apps/em_trending/tests
```

The tests drive the app over HTTP against a real PostgreSQL database (`PART11_TEST_DSN`, as for
the core's own tests).

## Layout

| File | Contents |
|---|---|
| `em_trending/schema.sql` | Locations, limits, results and reviews, registered as regulated tables |
| `em_trending/trends.py` | Excursion classification and the four trend rules (pure functions) |
| `em_trending/summary.py` | The monthly summary that the review record keeps |
| `em_trending/store.py` | Installation, reference data, audited writes and reads |
| `em_trending/demo_idp.py` | The stand-in identity provider (demo accounts, RS256 tokens) |
| `em_trending/web.py`, `templates/`, `static/` | The web app (no JavaScript) |
| `em_trending/chart.py` | Server-rendered SVG trend charts |
| `em_trending/seed.py` | Three months of demonstration data with the November story |
| `em_trending/scenario.py` | The scripted end-to-end run |
