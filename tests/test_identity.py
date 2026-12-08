"""Identity: token validation, actor derivation and role mapping.

Tokens are signed with a locally generated RSA key standing in for the identity provider,
using the Entra ID claim layout. A second key plays an attacker.
"""

from __future__ import annotations

import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from part11core.identity import (
    AuthenticationError,
    AuthorizationError,
    IdentityConfig,
    TokenValidator,
    map_roles,
    require_role,
)

TENANT = "11111111-2222-3333-4444-555555555555"
AUDIENCE = "api://part11-em-trending"
USER_OID = "9f8e7d6c-0000-4000-8000-123456789abc"

IDP_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ATTACKER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

CONFIG = IdentityConfig.for_entra(
    TENANT,
    AUDIENCE,
    role_map={"EM.Reviewer": "Reviewer", "EM.Approver": "Approver", "EM.Viewer": "Viewer"},
)


def validator() -> TokenValidator:
    return TokenValidator(CONFIG, key_resolver=lambda token: IDP_KEY.public_key())


def make_token(key=IDP_KEY, alg="RS256", **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": CONFIG.issuer,
        "aud": AUDIENCE,
        "tid": TENANT,
        "oid": USER_OID,
        "name": "Jane Doe",
        "preferred_username": "jane.doe@client.example",
        "roles": ["EM.Reviewer"],
        "scp": "access_as_user",
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "auth_time": now - 30,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg)


@pytest.mark.req("CORE-IAM-001", "CORE-IAM-003")
def test_valid_token_yields_principal_with_stable_actor():
    p = validator().validate(make_token())
    assert p.actor == USER_OID
    assert p.display_name == "Jane Doe"
    assert p.username == "jane.doe@client.example"
    assert p.roles == frozenset({"Reviewer"})


@pytest.mark.req("CORE-IAM-003")
def test_actor_is_directory_id_not_changeable_username():
    """A renamed user keeps the same actor, so their audit history stays linked."""
    before = validator().validate(make_token(preferred_username="jane.doe@client.example"))
    after = validator().validate(make_token(preferred_username="jane.smith@client.example"))
    assert before.actor == after.actor == USER_OID


@pytest.mark.req("CORE-IAM-002")
@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"exp": int(time.time()) - 3600}, "expired"),
        ({"iss": "https://login.microsoftonline.com/other-tenant/v2.0"}, "rejected"),
        ({"aud": "api://some-other-app"}, "rejected"),
        ({"tid": "99999999-0000-0000-0000-000000000000"}, "different tenant"),
        ({"oid": None}, "no 'oid' claim"),
        ({"exp": None}, "rejected"),
        ({"nbf": int(time.time()) + 3600}, "rejected"),
    ],
)
def test_invalid_claims_are_rejected(overrides, message):
    with pytest.raises(AuthenticationError, match=message):
        validator().validate(make_token(**overrides))


@pytest.mark.req("CORE-IAM-002")
def test_token_signed_by_another_key_is_rejected():
    with pytest.raises(AuthenticationError, match="rejected"):
        validator().validate(make_token(key=ATTACKER_KEY))


@pytest.mark.req("CORE-IAM-002")
def test_tampered_token_is_rejected():
    header, payload, signature = make_token().split(".")
    forged = jwt.utils.base64url_encode(
        jwt.utils.base64url_decode(payload).replace(b"EM.Reviewer", b"EM.Approver")
    ).decode()
    with pytest.raises(AuthenticationError):
        validator().validate(f"{header}.{forged}.{signature}")


@pytest.mark.req("CORE-IAM-002")
@pytest.mark.parametrize("alg", ["none", "HS256"])
def test_unsigned_or_symmetric_algorithms_are_rejected(alg):
    claims = jwt.decode(make_token(), options={"verify_signature": False})
    token = jwt.encode(claims, key="" if alg == "none" else "shared-secret-that-is-at-least-32-bytes-long", algorithm=alg)
    with pytest.raises(AuthenticationError, match="not allowed"):
        validator().validate(token)


@pytest.mark.req("CORE-IAM-002")
@pytest.mark.parametrize("token", ["", "not-a-jwt", "a.b.c"])
def test_missing_or_malformed_tokens_are_rejected(token):
    with pytest.raises(AuthenticationError):
        validator().validate(token)


@pytest.mark.req("CORE-IAM-004")
def test_unmapped_idp_roles_grant_nothing():
    p = validator().validate(make_token(roles=["Global.Admin", "EM.Reviewer", "SomethingElse"]))
    assert p.roles == frozenset({"Reviewer"})


@pytest.mark.req("CORE-IAM-004")
def test_no_roles_claim_means_no_roles():
    p = validator().validate(make_token(roles=None))
    assert p.roles == frozenset()
    with pytest.raises(AuthorizationError):
        require_role(p, "Viewer")


@pytest.mark.req("CORE-IAM-004")
def test_role_mapping_handles_single_string_and_non_string_values():
    assert map_roles("EM.Approver", CONFIG.role_map) == frozenset({"Approver"})
    assert map_roles(["EM.Approver", 42, None], CONFIG.role_map) == frozenset({"Approver"})


@pytest.mark.req("CORE-IAM-004")
def test_require_role_accepts_any_listed_role():
    p = validator().validate(make_token(roles=["EM.Approver"]))
    require_role(p, "Reviewer", "Approver")
    with pytest.raises(AuthorizationError, match="Reviewer"):
        require_role(p, "Reviewer")


@pytest.mark.req("CORE-IAM-005")
def test_last_authentication_time_is_exposed_for_signatures():
    now = int(time.time())
    assert validator().validate(make_token(auth_time=now - 10)).auth_time == now - 10
    assert validator().validate(make_token(auth_time=None)).auth_time is None


@pytest.mark.req("CORE-IAM-004")
def test_empty_role_map_grants_no_roles():
    cfg = IdentityConfig.for_entra(TENANT, AUDIENCE)  # no role_map configured
    v = TokenValidator(cfg, key_resolver=lambda token: IDP_KEY.public_key())
    assert v.validate(make_token(roles=["EM.Approver", "Global.Admin"])).roles == frozenset()


def test_printed_name_comes_only_from_name_claim():
    p = validator().validate(make_token(name=None))
    assert p.printed_name is None
    assert p.display_name == "jane.doe@client.example"


def test_okta_preset_uses_okta_conventions():
    cfg = IdentityConfig.for_okta("client.okta.com", "api://part11", role_map={"em-reviewers": "Reviewer"})
    assert cfg.issuer == "https://client.okta.com/oauth2/default"
    assert cfg.jwks_url == "https://client.okta.com/oauth2/default/v1/keys"
    assert (cfg.actor_claim, cfg.roles_claim, cfg.tenant_id) == ("uid", "groups", None)
