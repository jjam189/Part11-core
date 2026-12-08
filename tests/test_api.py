"""API integration: authenticated requests write audit entries attributed to the token's user."""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from part11core.api import Part11, Principal
from tests.conftest import APP_PASSWORD, APP_ROLE, _dsn_with
from tests.test_identity import USER_OID, make_token, validator


class Correction(BaseModel):
    cfu: int
    reason: str
    actor: str | None = None  # a hostile client may send this; it must be ignored


def build_app(dsn: str) -> FastAPI:
    part11 = Part11(validator=validator(), dsn=dsn)
    app = FastAPI()

    @app.post("/em-results")
    def create(user: Principal = Depends(part11.require_role("Reviewer"))):
        with part11.audited(user) as conn:
            rid = conn.execute(
                "INSERT INTO em_result (location, cfu) VALUES ('Room 101', 0) RETURNING id"
            ).fetchone()[0]
        return {"id": str(rid)}

    @app.patch("/em-results/{rid}")
    def correct(rid: str, body: Correction, user: Principal = Depends(part11.require_role("Reviewer"))):
        with part11.audited(user, reason=body.reason) as conn:
            conn.execute("UPDATE em_result SET cfu = %s WHERE id = %s", (body.cfu, rid))
        return {"ok": True}

    @app.get("/admin")
    def admin(user: Principal = Depends(part11.require_role("Administrator"))):
        return {"ok": True}

    return app


@pytest.fixture()
def client(database):
    dsn = _dsn_with(dbname=database, user=APP_ROLE, password=APP_PASSWORD)
    return TestClient(build_app(dsn))


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.req("CORE-IAM-001")
def test_request_without_token_is_rejected(client):
    r = client.post("/em-results")
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.req("CORE-IAM-001", "CORE-IAM-002")
def test_request_with_invalid_token_is_rejected(client):
    r = client.post("/em-results", headers=auth(make_token(aud="api://other")))
    assert r.status_code == 401


@pytest.mark.req("CORE-IAM-004")
def test_request_without_required_role_is_forbidden(client):
    assert client.get("/admin", headers=auth(make_token())).status_code == 403
    assert client.post("/em-results", headers=auth(make_token(roles=["EM.Viewer"]))).status_code == 403


@pytest.mark.req("CORE-IAM-003", "CORE-AUD-001")
def test_audit_actor_comes_from_token_not_request_body(client, app_conn):
    rid = client.post("/em-results", headers=auth(make_token())).json()["id"]
    r = client.patch(
        f"/em-results/{rid}",
        headers=auth(make_token()),
        json={"cfu": 4, "reason": "Plate re-read", "actor": "someone.else@client.example"},
    )
    assert r.status_code == 200
    actors = [
        row[0]
        for row in app_conn.execute(
            "SELECT actor FROM part11.audit_log WHERE record_id = %s ORDER BY id", (rid,)
        ).fetchall()
    ]
    assert actors == [USER_OID, USER_OID]
