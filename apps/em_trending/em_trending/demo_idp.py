"""A stand-in identity provider for the demo.

In a real deployment the client's identity provider (Entra ID, Okta) authenticates people and
issues the tokens, and the Part 11 core only validates them. This module plays that part so the
demo runs on a laptop: it holds a few demo accounts, checks their passwords, and issues RS256
access tokens with the claims the core requires. Nothing here is meant for production use.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from part11core.identity import IdentityConfig, TokenValidator

ISSUER = "https://idp.em-demo.local"
AUDIENCE = "em-trending-demo"
TOKEN_LIFETIME_SECONDS = 8 * 3600

ROLE_MAP = {"Lab.Tech": "Technician", "QA.Reviewer": "Reviewer", "QA.Approver": "Approver"}


@dataclass(frozen=True)
class DemoAccount:
    oid: str            # stable identifier, recorded in the audit trail
    username: str
    name: str           # printed name, shown in signature manifestations
    title: str
    app_roles: tuple[str, ...]
    password: str       # demo only: shown on the login page


DEMO_ACCOUNTS = (
    DemoAccount("6f1c2a52-8d0e-4b7a-9c43-1e5a7d2b9f01", "mchen@suite2.example", "Maria Chen",
                "EM Technician", ("Lab.Tech",), "demo-tech"),
    DemoAccount("b84e7d19-3c5a-4f2e-a1d6-7c9b0e4f8a12", "spatel@suite2.example", "Sam Patel",
                "QA Specialist", ("QA.Reviewer",), "demo-qa"),
    DemoAccount("2d9a6c3e-71b4-4e08-b5f2-9a3c8d1e6b23", "aromero@suite2.example", "Alex Romero",
                "QA Manager", ("QA.Approver",), "demo-approver"),
)


class DemoIdentityProvider:
    def __init__(self, accounts: tuple[DemoAccount, ...] = DEMO_ACCOUNTS):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._kid = uuid.uuid4().hex
        self._salt = secrets.token_bytes(16)
        self._accounts = {a.username: a for a in accounts}
        self._hashes = {a.username: self._hash(a.password) for a in accounts}

    def _hash(self, password: str) -> bytes:
        return hashlib.scrypt(password.encode(), salt=self._salt, n=2**14, r=8, p=1)

    @property
    def accounts(self) -> tuple[DemoAccount, ...]:
        return tuple(self._accounts.values())

    def authenticate(self, username: str, password: str) -> str | None:
        """Check the password and issue a fresh access token, or return None. Every successful
        call is a new authentication event, so the token's auth_time is now."""
        account = self._accounts.get(username)
        expected = self._hashes.get(username)
        supplied = self._hash(password or "")
        if account is None or expected is None or not hmac.compare_digest(expected, supplied):
            return None
        return self.issue(account)

    def issue(self, account: DemoAccount, auth_time: int | None = None) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": AUDIENCE, "iat": now, "nbf": now, "exp": now + TOKEN_LIFETIME_SECONDS,
            "auth_time": auth_time if auth_time is not None else now,
            "oid": account.oid, "name": account.name, "preferred_username": account.username,
            "roles": list(account.app_roles), "scp": "em.readwrite", "idtyp": "user",
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(claims, self._key, algorithm="RS256", headers={"kid": self._kid})

    def key_resolver(self, token: str):
        if jwt.get_unverified_header(token).get("kid") != self._kid:
            raise jwt.InvalidTokenError("unknown signing key")
        return self._key.public_key()

    def validator(self) -> TokenValidator:
        config = IdentityConfig(issuer=ISSUER, audience=AUDIENCE, jwks_url="https://idp.em-demo.local/keys",
                                role_map=ROLE_MAP, required_scope="em.readwrite")
        return TokenValidator(config, key_resolver=self.key_resolver)
