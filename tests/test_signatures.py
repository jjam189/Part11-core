"""Electronic signatures: binding, re-authentication, separation of duties, immutability."""

from __future__ import annotations

import itertools
import time
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from part11core import audited_transaction, verify_audit_chain
from part11core.identity import AuthorizationError
from part11core.signatures import (
    ReauthenticationRequired,
    SignatureRejected,
    record_signatures,
    sign_record,
)
from tests.conftest import bypass_controls
from tests.test_identity import make_token, validator

REVIEWER_OID = "aaaaaaaa-0000-4000-8000-000000000001"
APPROVER_OID = "bbbbbbbb-0000-4000-8000-000000000002"
BOTH_OID = "cccccccc-0000-4000-8000-000000000003"
TABLE = "public.em_result"


_auth_events = itertools.count()


def principal(oid, roles, name="Jane Doe", username="jane.doe@client.example", auth_age=None):
    """A freshly authenticated user. Each call is a distinct authentication event, because
    every signature requires its own (CORE-SIG-010)."""
    if auth_age is None:
        auth_age = 10 + next(_auth_events)
    return validator().validate(
        make_token(
            oid=oid,
            roles=roles,
            name=name,
            preferred_username=username,
            auth_time=int(time.time()) - auth_age,
        )
    )


# Built per call, so the 5-minute re-authentication window never depends on suite run time.
def reviewer():
    return principal(REVIEWER_OID, ["EM.Reviewer"])


def approver():
    return principal(APPROVER_OID, ["EM.Approver"], name="Sam Lee", username="sam.lee@client.example")


def both():
    return principal(BOTH_OID, ["EM.Reviewer", "EM.Approver"], name="Pat Kim", username="pat.kim@client.example")


def new_record(conn, cfu=3):
    with audited_transaction(conn, "lab.tech@client.example"):
        return str(
            conn.execute(
                "INSERT INTO em_result (location, cfu) VALUES ('Grade B, Room 204', %s) RETURNING id",
                (cfu,),
            ).fetchone()[0]
        )


def correct(conn, rid, cfu):
    with audited_transaction(conn, "lab.tech@client.example", reason="Plate re-read"):
        conn.execute("UPDATE em_result SET cfu = %s WHERE id = %s", (cfu, rid))


@pytest.mark.req("CORE-SIG-001")
def test_signature_records_signer_time_and_meaning_and_manifests_them(app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED", comment="Counts match plate")
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert (sig.signer_actor, sig.signer_name, sig.meaning, sig.record_version) == (
        REVIEWER_OID, "Jane Doe", "REVIEWED", 1
    )
    assert sig.comment == "Counts match plate"
    assert abs(datetime.now(timezone.utc) - sig.signed_at) < timedelta(seconds=10)
    text = sig.manifestation()
    assert text.startswith("Electronically signed by Jane Doe (jane.doe@client.example) on ")
    assert text.endswith("UTC. Meaning: Reviewed.")


@pytest.mark.req("CORE-SIG-002")
def test_signing_a_version_other_than_current_is_refused(app_conn):
    rid = new_record(app_conn)
    correct(app_conn, rid, 4)  # now version 2; the reviewer was shown version 1
    with pytest.raises(SignatureRejected, match="record changed since it was displayed"):
        sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")


@pytest.mark.req("CORE-SIG-003")
def test_stale_authentication_requires_reauthentication(app_conn):
    rid = new_record(app_conn)
    stale = principal(REVIEWER_OID, ["EM.Reviewer"], auth_age=900)
    with pytest.raises(ReauthenticationRequired):
        sign_record(app_conn, stale, TABLE, rid, 1, "REVIEWED")
    assert record_signatures(app_conn, TABLE, rid) == []


@pytest.mark.req("CORE-SIG-003")
@pytest.mark.parametrize("auth_time_offset", [-900, +900])
def test_database_enforces_reauthentication_window_independently(app_conn, auth_time_offset):
    """Even if application code skipped its own check, the database refuses."""
    rid = new_record(app_conn)
    # A whole-second time, as identity providers issue, so only the window can refuse it
    auth_time = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=auth_time_offset)
    with pytest.raises(psycopg.Error, match="re-authentication within 300 seconds"):
        with audited_transaction(app_conn, REVIEWER_OID, reason="Electronic signature"):
            app_conn.execute(
                "SELECT part11.sign_record(%s::regclass, %s, 1, 'REVIEWED', 'Jane Doe', 'jane', %s)",
                (TABLE, rid, auth_time),
            )


@pytest.mark.req("CORE-SIG-004")
def test_signature_stops_applying_once_record_changes(app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    assert record_signatures(app_conn, TABLE, rid)[0].applies_to_current is True
    correct(app_conn, rid, 9)
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert sig.applies_to_current is False
    assert sig.verified is True  # still a valid signature on version 1


@pytest.mark.req("CORE-SIG-004", "CORE-SIG-005")
def test_content_altered_behind_the_controls_invalidates_signature(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    bypass_controls(owner_conn, ["public.em_result"],
                    "UPDATE em_result SET cfu = 0 WHERE id = %s", (rid,))  # no version bump
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert sig.applies_to_current is False


@pytest.mark.req("CORE-SIG-005")
def test_signature_cannot_be_transferred_to_another_record(app_conn, owner_conn):
    rid_a, rid_b = new_record(app_conn, cfu=1), new_record(app_conn, cfu=2)
    sign_record(app_conn, reviewer(), TABLE, rid_a, 1, "REVIEWED")
    bypass_controls(owner_conn, ["part11.signature"],
                    "UPDATE part11.signature SET record_id = %s", (rid_b,))
    (moved,) = record_signatures(app_conn, TABLE, rid_b)
    assert moved.applies_to_current is False
    assert moved.verified is False
    assert verify_audit_chain(app_conn) == []  # the SIGN audit entry still names record A


@pytest.mark.req("CORE-SIG-006")
def test_same_person_cannot_review_and_approve_same_version(app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, both(), TABLE, rid, 1, "REVIEWED")
    with pytest.raises(SignatureRejected, match="cannot sign a record version as both"):
        sign_record(app_conn, both(), TABLE, rid, 1, "APPROVED")
    sign_record(app_conn, approver(), TABLE, rid, 1, "APPROVED")
    assert [s.meaning for s in record_signatures(app_conn, TABLE, rid)] == ["REVIEWED", "APPROVED"]


@pytest.mark.req("CORE-SIG-006")
def test_duplicate_signature_is_refused(app_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    with pytest.raises(SignatureRejected, match="already signed"):
        sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")


@pytest.mark.req("CORE-SIG-007")
def test_signing_requires_the_role_for_that_meaning(app_conn):
    rid = new_record(app_conn)
    viewer = principal("dddddddd-0000-4000-8000-000000000004", ["EM.Viewer"])
    with pytest.raises(AuthorizationError):
        sign_record(app_conn, viewer, TABLE, rid, 1, "REVIEWED")
    with pytest.raises(AuthorizationError):
        sign_record(app_conn, reviewer(), TABLE, rid, 1, "APPROVED")
    with pytest.raises(AuthorizationError, match="no role is configured"):
        sign_record(app_conn, reviewer(), TABLE, rid, 1, "WITNESSED")


@pytest.mark.req("CORE-SIG-008")
def test_signing_is_recorded_in_the_audit_trail(app_conn):
    rid = new_record(app_conn)
    sig_id = sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    actor, action, reason, data = app_conn.execute(
        "SELECT actor, action, reason, new_data FROM part11.audit_log"
        " WHERE record_id = %s ORDER BY id DESC LIMIT 1",
        (rid,),
    ).fetchone()
    assert (actor, action, reason) == (REVIEWER_OID, "SIGN", "Electronic signature: REVIEWED")
    assert data["id"] == sig_id
    assert verify_audit_chain(app_conn) == []


@pytest.mark.req("CORE-SIG-008")
@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO part11.signature (table_name, record_id, record_version, content_hash,"
        " signer_actor, signer_name, signer_username, meaning, signed_at, auth_time)"
        " VALUES ('public.em_result', 'x', 1, 'h', 'forged', 'Forged', 'f', 'APPROVED', now(), now())",
        "UPDATE part11.signature SET signer_name = 'Someone Else'",
        "DELETE FROM part11.signature",
    ],
)
def test_signatures_cannot_be_written_or_altered_directly(app_conn, statement):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app_conn.transaction():
            app_conn.execute(statement)


@pytest.mark.req("CORE-SIG-008")
def test_owner_cannot_alter_signatures_while_controls_active(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    with pytest.raises(psycopg.Error, match="append-only"):
        with owner_conn.transaction():
            owner_conn.execute("UPDATE part11.signature SET signer_name = 'Someone Else'")


@pytest.mark.req("CORE-SIG-009")
def test_deleted_records_and_unknown_meanings_cannot_be_signed(app_conn):
    rid = new_record(app_conn)
    with audited_transaction(app_conn, "lab.tech@client.example", reason="entered in error"):
        app_conn.execute("UPDATE em_result SET is_deleted = true WHERE id = %s", (rid,))
    with pytest.raises(SignatureRejected, match="deleted record cannot be signed"):
        sign_record(app_conn, reviewer(), TABLE, rid, 2, "REVIEWED")

    rid2 = new_record(app_conn)
    with pytest.raises(SignatureRejected, match="not a configured signature meaning"):
        sign_record(app_conn, reviewer(), TABLE, rid2, 1, "WITNESSED", signing_roles={"WITNESSED": ("Reviewer",)})


@pytest.mark.req("CORE-SIG-005")
def test_altered_signature_details_fail_verification(app_conn, owner_conn):
    rid = new_record(app_conn)
    sign_record(app_conn, reviewer(), TABLE, rid, 1, "REVIEWED")
    bypass_controls(owner_conn, ["part11.signature"],
                    "UPDATE part11.signature SET signer_name = 'Someone Else'")
    (sig,) = record_signatures(app_conn, TABLE, rid)
    assert sig.verified is False


@pytest.mark.req("CORE-SIG-001")
def test_signing_requires_a_printed_name_in_the_token(app_conn):
    rid = new_record(app_conn)
    nameless = validator().validate(
        make_token(oid=REVIEWER_OID, roles=["EM.Reviewer"], name=None, auth_time=int(time.time()))
    )
    with pytest.raises(SignatureRejected, match="printed name"):
        sign_record(app_conn, nameless, TABLE, rid, 1, "REVIEWED")
