"""Identity: validate tokens from the client's identity provider and map them to roles.

Built on standard OpenID Connect so it works with Microsoft Entra ID (the default
configuration) and Okta. The app never sees or stores passwords: users authenticate at the
client's identity provider, and the API accepts only signed access tokens issued for it.

Entra ID setup, per client:
  * Register the API as an app, define App Roles (for example Viewer, Reviewer, Approver,
    Administrator) and assign users or groups to them. App Roles arrive in the ``roles``
    claim and avoid the group-overage problem of the ``groups`` claim.
  * Add the optional claim ``auth_time`` to access tokens. Electronic signatures
    (increment 3) use it to prove the signer re-authenticated just before signing.
"""

from __future__ import annotations

import threading
import time

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import jwt

from part11core.db import is_safe_text
from part11core.errors import AuthenticationError, AuthorizationError

ALLOWED_ALGORITHMS = ("RS256",)  # CORE-IAM-002: asymmetric signatures only, never "none"
CLOCK_SKEW_SECONDS = 60
MAX_TOKEN_LIFETIME_SECONDS = 24 * 3600  # Entra issues 60 to 90 minute tokens by default


@dataclass(frozen=True)
class IdentityConfig:
    """Per-deployment identity settings. One deployment trusts exactly one issuer."""

    issuer: str
    audience: str
    jwks_url: str
    actor_claim: str = "oid"             # Entra: directory object ID. Okta: use "uid" or "sub".
    roles_claim: str = "roles"
    name_claim: str = "name"
    username_claim: str = "preferred_username"
    tenant_id: str | None = None         # Entra: must match the "tid" claim when set
    required_scope: str | None = None    # delegated scope the token must carry, if set
    allowed_client_ids: frozenset[str] | None = None  # if set, only these client apps (azp)
    role_map: Mapping[str, str] = field(default_factory=dict)  # IdP role value -> app role;
                                                               # empty grants no roles

    @classmethod
    def for_entra(
        cls,
        tenant_id: str,
        audience: str,
        role_map: Mapping[str, str] | None = None,
        required_scope: str | None = "access_as_user",
    ) -> "IdentityConfig":
        return cls(
            issuer=f"https://login.microsoftonline.com/{tenant_id}/v2.0",
            audience=audience,
            jwks_url=f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys",
            tenant_id=tenant_id,
            role_map=dict(role_map or {}),
            required_scope=required_scope,
        )

    @classmethod
    def for_okta(
        cls,
        okta_domain: str,
        audience: str,
        auth_server: str = "default",
        role_map: Mapping[str, str] | None = None,
    ) -> "IdentityConfig":
        base = f"https://{okta_domain}/oauth2/{auth_server}"
        return cls(
            issuer=base,
            audience=audience,
            jwks_url=f"{base}/v1/keys",
            actor_claim="uid",
            roles_claim="groups",
            username_claim="sub",
            role_map=dict(role_map or {}),
        )


@dataclass(frozen=True)
class Principal:
    """An authenticated user, as the rest of the core sees them."""

    actor: str                 # stable ID written to the audit trail
    display_name: str          # for screens; falls back to username or actor
    printed_name: str | None   # the name claim only; required to sign (21 CFR 11.50)
    username: str
    roles: frozenset[str]      # app roles after mapping
    auth_time: int | None      # epoch seconds of the last interactive authentication
    issued_at: int | None
    claims: Mapping[str, Any] = field(repr=False, compare=False)

    def has_role(self, role: str) -> bool:
        return role in self.roles


SigningKeyResolver = Callable[[str], Any]
"""Given a raw JWT, return the public key that should verify it."""


JWKS_MIN_REFRESH_SECONDS = 60
JWKS_FETCH_TIMEOUT_SECONDS = 5


def jwks_key_resolver(jwks_url: str, min_refresh_seconds: float = JWKS_MIN_REFRESH_SECONDS,
                      timeout: float = JWKS_FETCH_TIMEOUT_SECONDS) -> SigningKeyResolver:
    """Resolve signing keys from the identity provider's published JWKS (CORE-IAM-002).

    Every fetch of the key set, the first one included, goes through one limiter: at most
    one fetch per ``min_refresh_seconds``, with a short timeout. The last key set fetched
    successfully is kept and used while the identity provider cannot be reached. A token
    naming a key that is not in the key set is refused without a network call unless a
    fetch is due, so unauthenticated callers cannot make the service hammer the identity
    provider, during an outage or otherwise.
    """
    client = jwt.PyJWKClient(jwks_url, cache_keys=False, cache_jwk_set=False, timeout=timeout)
    lock = threading.Lock()
    state = {"keys": None, "last_attempt": float("-inf")}

    def fetch_if_due() -> None:
        with lock:
            now = time.monotonic()
            if now - state["last_attempt"] < min_refresh_seconds:
                return
            state["last_attempt"] = now
            try:
                state["keys"] = client.get_signing_keys(refresh=True)
            except jwt.PyJWTError:
                pass  # keep the last good key set; the caller refuses the token if it has none

    def find(kid: str | None):
        for key in state["keys"] or ():
            if key.key_id == kid:
                return key.key
        return None

    def resolve(token: str):
        kid = jwt.get_unverified_header(token).get("kid")
        if state["keys"] is None:
            fetch_if_due()
        key = find(kid)
        if key is None:
            fetch_if_due()      # key rotation, at most once per interval
            key = find(kid)
        if key is None:
            raise AuthenticationError("token is signed with an unknown key")
        return key

    return resolve


class TokenValidator:
    def __init__(self, config: IdentityConfig, key_resolver: SigningKeyResolver | None = None):
        self.config = config
        self._resolve_key = key_resolver or jwks_key_resolver(config.jwks_url)

    def validate(self, token: str) -> Principal:
        """Validate a bearer access token and return the principal. Raises AuthenticationError,
        and only AuthenticationError, for any token that is not accepted."""
        try:
            return self._validate(token)
        except AuthenticationError:
            raise
        except Exception as exc:  # malformed claims must fail closed as an authentication error
            raise AuthenticationError(f"token rejected: {type(exc).__name__}") from None

    def _validate(self, token: str) -> Principal:
        if not token:
            raise AuthenticationError("missing bearer token")
        cfg = self.config

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"malformed token: {exc}") from None
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise AuthenticationError(f"token algorithm {header.get('alg')!r} is not allowed")

        try:
            key = self._resolve_key(token)
            claims = jwt.decode(
                token,
                key=key,
                algorithms=list(ALLOWED_ALGORITHMS),
                audience=cfg.audience,
                issuer=cfg.issuer,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError:
            raise AuthenticationError("token has expired") from None
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"token rejected: {exc}") from None

        iat, exp = _int_or_none(claims.get("iat")), _int_or_none(claims.get("exp"))
        if iat is None or exp is None or exp - iat > MAX_TOKEN_LIFETIME_SECONDS:
            raise AuthenticationError("token lifetime exceeds the allowed maximum")
        raw_auth_time = claims.get("auth_time")
        if raw_auth_time is not None and (type(raw_auth_time) is not int or raw_auth_time <= 0):
            raise AuthenticationError("auth_time claim is not a valid timestamp")
        auth_time = raw_auth_time
        if auth_time is not None and auth_time > iat + CLOCK_SKEW_SECONDS:
            raise AuthenticationError("token claims an authentication after it was issued")

        if cfg.tenant_id is not None and claims.get("tid") != cfg.tenant_id:
            raise AuthenticationError("token was issued for a different tenant")

        # CORE-IAM-006: only delegated access tokens issued to a person. Application-only
        # tokens and ID tokens carry no delegated scopes ("scp") and are refused, so neither
        # a service principal nor a replayed sign-in token can act as a user.
        idtyp = claims.get("idtyp")
        if idtyp is not None and (not isinstance(idtyp, str) or idtyp.lower() != "user"):
            raise AuthenticationError("application tokens cannot act as a user")
        scopes = _scopes(claims.get("scp"))
        if not scopes:
            raise AuthenticationError("token carries no delegated scopes; a user access token is required")
        if cfg.required_scope is not None and cfg.required_scope not in scopes:
            raise AuthenticationError(f"token lacks the required scope {cfg.required_scope!r}")
        if cfg.allowed_client_ids is not None:
            # Entra v2: azp; Entra v1: appid; Okta: cid
            client = next((claims[k] for k in ("azp", "appid", "cid") if k in claims), None)
            if client not in cfg.allowed_client_ids:
                raise AuthenticationError("token was issued to a client application that is not allowed")

        actor = claims.get(cfg.actor_claim)
        if not isinstance(actor, str) or not actor.strip():
            raise AuthenticationError(f"token has no {cfg.actor_claim!r} claim to identify the user")
        # Refuse rather than normalize: the audit trail must record exactly the identity the
        # identity provider asserted (CORE-IAM-003).
        # The same character rules as the audit trail, so a token the core would refuse to
        # record is refused here, with a security log entry, rather than later as an error
        if actor != actor.strip() or len(actor) > 256 or not actor.isprintable() or not is_safe_text(actor):
            raise AuthenticationError(f"the {cfg.actor_claim!r} claim is not a valid identifier")

        name = claims.get(cfg.name_claim)
        printed_name = name.strip() if isinstance(name, str) and name.strip() else None
        return Principal(
            actor=actor,
            display_name=printed_name or str(claims.get(cfg.username_claim) or actor),
            printed_name=printed_name,
            username=str(claims.get(cfg.username_claim) or ""),
            roles=map_roles(claims.get(cfg.roles_claim), cfg.role_map),
            auth_time=auth_time,
            issued_at=iat,
            claims=claims,
        )


def map_roles(raw: Any, role_map: Mapping[str, str]) -> frozenset[str]:
    """Translate IdP role values to app roles (CORE-IAM-004).

    Fails closed: unmapped values grant nothing, and an empty map grants no roles at all.
    """
    if raw is None or not role_map:
        return frozenset()
    if isinstance(raw, str):
        values: Iterable[Any] = [raw]
    elif isinstance(raw, list):
        values = raw
    else:
        return frozenset()  # unexpected shapes (dict, number) grant nothing
    return frozenset(role_map[v] for v in values if isinstance(v, str) and v in role_map)


def require_role(principal: Principal, *roles: str) -> None:
    """Raise AuthorizationError unless the principal holds at least one of ``roles``."""
    if not any(principal.has_role(r) for r in roles):
        raise AuthorizationError(f"requires one of: {', '.join(roles)}")


def _scopes(raw: Any) -> frozenset[str]:
    """Entra sends scopes as one space-separated string; Okta sends a list."""
    if isinstance(raw, str):
        return frozenset(raw.split())
    if isinstance(raw, list):
        return frozenset(v for v in raw if isinstance(v, str) and v)
    return frozenset()


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
