"""FastAPI integration: authenticate every request and attribute database writes to the user.

Usage in a client module::

    from fastapi import Depends, FastAPI
    from part11core.api import Part11, Principal

    part11 = Part11(validator=TokenValidator(IdentityConfig.for_entra(...)), dsn=APP_DSN)
    app = FastAPI()

    @app.patch("/em-results/{rid}")
    def correct(rid: str, body: Correction,
                user: Principal = Depends(part11.require_role("Reviewer"))):
        with part11.audited(user, reason=body.reason) as conn:
            conn.execute("UPDATE em_result SET cfu = %s WHERE id = %s", (body.cfu, rid))

The audit actor always comes from the validated token, never from the request body
(CORE-IAM-003).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import psycopg
from fastapi import Depends, HTTPException, Request, status

from part11core.db import audited_transaction
from part11core.errors import (
    AuthenticationError,
    AuthorizationError,
    ReauthenticationRequired,
    SignatureRejected,
)
from part11core.identity import Principal, TokenValidator, require_role
from part11core.signatures import DEFAULT_SIGNING_ROLES, sign_record

__all__ = ["Part11", "Principal"]

# Security events (failed authentication, refused authorization, refused signatures) are
# logged here without tokens or personal data beyond the stable actor ID. Ship this logger
# to the client's central log store with the deployment (CORE-SYS-004).
security_log = logging.getLogger("part11core.security")


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_TLS_MODES = {"require", "verify-ca", "verify-full"}


def check_dsn_security(dsn: str) -> None:
    """Refuse a database connection that could travel unencrypted over a network.

    Unix sockets and loopback addresses are allowed without TLS; any other host must use
    sslmode require, verify-ca or verify-full (verify-full recommended in production).
    """
    params = psycopg.conninfo.conninfo_to_dict(dsn)
    hosts = [h for h in str(params.get("host", "")).split(",") if h]
    remote = [h for h in hosts if not h.startswith("/") and h not in _LOCAL_HOSTS]
    if remote and params.get("sslmode") not in _TLS_MODES:
        raise ValueError(
            f"database host {remote[0]!r} needs sslmode=verify-full (or require/verify-ca)"
        )


class Part11:
    def __init__(self, validator: TokenValidator, dsn: str, signing_roles=DEFAULT_SIGNING_ROLES):
        check_dsn_security(dsn)
        self.validator = validator
        self.dsn = dsn
        self.signing_roles = signing_roles

    def current_user(self, request: Request) -> Principal:
        header = request.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            security_log.warning("authentication failed: no bearer token (path=%r)", request.url.path)
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "bearer token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return self.validator.validate(token.strip())
        except AuthenticationError as exc:
            # The reason is logged for investigation but not returned, so callers cannot use
            # the API to learn which check a forged token failed.
            # %r escapes control characters, so attacker-supplied text (for example a JWT kid
            # echoed in an error) cannot forge log lines.
            security_log.warning("authentication failed: %r (path=%r)", str(exc), request.url.path)
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            ) from None

    def require_role(self, *roles: str) -> Callable[..., Principal]:
        def dependency(user: Principal = Depends(self.current_user)) -> Principal:
            try:
                require_role(user, *roles)
            except AuthorizationError as exc:
                security_log.warning("authorization refused: actor=%r %r", user.actor, str(exc))
                raise HTTPException(status.HTTP_403_FORBIDDEN, "forbidden") from None
            return user

        return dependency

    @contextmanager
    def audited(self, user: Principal, reason: str | None = None) -> Iterator[psycopg.Connection]:
        """Open a connection and a transaction attributed to the authenticated user."""
        with psycopg.connect(self.dsn) as conn:
            with audited_transaction(conn, actor=user.actor, reason=reason):
                yield conn

    def sign(
        self,
        user: Principal,
        table: str,
        record_id: str,
        expected_version: int,
        meaning: str,
        comment: str | None = None,
    ) -> str:
        """Apply an electronic signature, translating refusals into HTTP responses.

        A stale login returns 401 with an RFC 9470 step-up challenge, telling the front end
        to send the user back to the identity provider with ``prompt=login`` and
        ``max_age=0`` before retrying.
        """
        with psycopg.connect(self.dsn) as conn:
            try:
                return sign_record(
                    conn, user, table, record_id, expected_version, meaning, comment,
                    signing_roles=self.signing_roles,
                )
            except ReauthenticationRequired as exc:
                security_log.info("signature needs re-authentication: actor=%r", user.actor)
                raise HTTPException(
                    status.HTTP_401_UNAUTHORIZED,
                    str(exc),
                    headers={
                        "WWW-Authenticate": (
                            'Bearer error="insufficient_user_authentication", '
                            f'error_description="{exc}", max_age="{exc.max_age}"'
                        )
                    },
                ) from None
            except AuthorizationError as exc:
                security_log.warning("signature refused: actor=%r %r", user.actor, str(exc))
                raise HTTPException(status.HTTP_403_FORBIDDEN, "forbidden") from None
            except SignatureRejected as exc:
                # The detail goes only to an authenticated user holding the signing role, who
                # needs it to act (for example, reload a record that changed).
                security_log.warning("signature refused: actor=%r %r", user.actor, str(exc))
                raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
