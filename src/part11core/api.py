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

from collections.abc import Callable, Iterator
from contextlib import contextmanager

import psycopg
from fastapi import Depends, HTTPException, Request, status

from part11core.db import audited_transaction
from part11core.identity import (
    AuthenticationError,
    AuthorizationError,
    Principal,
    TokenValidator,
    require_role,
)

__all__ = ["Part11", "Principal"]


class Part11:
    def __init__(self, validator: TokenValidator, dsn: str):
        self.validator = validator
        self.dsn = dsn

    def current_user(self, request: Request) -> Principal:
        header = request.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "bearer token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return self.validator.validate(token.strip())
        except AuthenticationError as exc:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                str(exc),
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            ) from None

    def require_role(self, *roles: str) -> Callable[..., Principal]:
        def dependency(user: Principal = Depends(self.current_user)) -> Principal:
            try:
                require_role(user, *roles)
            except AuthorizationError as exc:
                raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from None
            return user

        return dependency

    @contextmanager
    def audited(self, user: Principal, reason: str | None = None) -> Iterator[psycopg.Connection]:
        """Open a connection and a transaction attributed to the authenticated user."""
        with psycopg.connect(self.dsn) as conn:
            with audited_transaction(conn, actor=user.actor, reason=reason):
                yield conn
