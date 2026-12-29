"""Sign in with Keycloak: authorization code flow with PKCE, finished on the server (F1)."""

import base64
import hashlib
import secrets
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx2
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from psycopg_pool import ConnectionPool

from secure_rag.api.services import get_pool, get_verifier
from secure_rag.audit.log import record
from secure_rag.auth.sessions import (
    COOKIE,
    SESSION_SECONDS,
    Session,
    browser_session,
    sessions,
)
from secure_rag.auth.tokens import InvalidToken, TokenVerifier
from secure_rag.config import get_settings
from secure_rag.db.session import find_user

LOGIN_COOKIE = "login"
LOGIN_SECONDS = 600

router = APIRouter()


def _set_cookie(response: Response, name: str, value: str, seconds: int, path: str) -> None:
    response.set_cookie(
        name,
        value,
        max_age=seconds,
        path=path,
        httponly=True,
        samesite="lax",
        # Plain HTTP is used on this machine only.
        secure=get_settings().public_url.startswith("https://"),
    )


def _callback_url() -> str:
    return f"{get_settings().public_url}/auth/callback"


def keycloak(action: str, **form: str) -> dict[str, Any] | None:
    """Ask Keycloak directly, without the browser. None if it refuses."""
    settings = get_settings()
    response = httpx2.post(
        f"{settings.oidc_backchannel_url}/protocol/openid-connect/{action}",
        data={"client_id": settings.oidc_client_id, **form},
        timeout=5,
        trust_env=False,
    )
    if 400 <= response.status_code < 500:
        return None
    response.raise_for_status()
    return dict(response.json()) if response.content else {}


@router.get("/login")
def login() -> Response:
    settings = get_settings()
    state, secret = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    digest = hashlib.sha256(secret.encode()).digest()
    query = {
        "client_id": settings.oidc_client_id,
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": _callback_url(),
        "state": state,
        "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        "code_challenge_method": "S256",
    }
    url = f"{settings.oidc_issuer}/protocol/openid-connect/auth?{urlencode(query)}"
    response = RedirectResponse(url, 303)
    # Ties the answer to this browser, so nobody can be signed in to someone else's account.
    _set_cookie(response, LOGIN_COOKIE, f"{state}.{secret}", LOGIN_SECONDS, "/auth")
    return response


@router.get("/auth/callback")
def callback(
    pool: Annotated[ConnectionPool, Depends(get_pool)],
    verifier: Annotated[TokenVerifier, Depends(get_verifier)],
    code: str = "",
    state: str = "",
    login: Annotated[str, Cookie()] = "",
    session: Annotated[str, Cookie()] = "",
) -> Response:
    failed = HTTPException(400, "Signing in did not work. Please try again.")
    expected, _, secret = login.partition(".")
    if not (code and expected and secrets.compare_digest(expected.encode(), state.encode())):
        raise failed
    tokens = keycloak(
        "token",
        grant_type="authorization_code",
        code=code,
        redirect_uri=_callback_url(),
        code_verifier=secret,
    )
    if tokens is None:
        raise failed
    try:
        claims = verifier.verify(tokens["access_token"])
    except InvalidToken:
        raise failed from None
    user = find_user(pool, claims)
    if user is None:
        # Otherwise Keycloak would pick this account again without asking.
        keycloak("logout", refresh_token=tokens["refresh_token"])
        raise HTTPException(403, "This account has no access here.")
    record(pool, claims.tenant, user, "sign_in", "allowed")
    sessions.end(session)
    response = RedirectResponse("/chat", 303)
    key = sessions.start(claims, tokens["refresh_token"])
    _set_cookie(response, COOKIE, key, SESSION_SECONDS, "/")
    response.delete_cookie(LOGIN_COOKIE, path="/auth")
    return response


@router.post("/logout", status_code=204)
def logout(
    request: Request, session: Annotated[Session | None, Depends(browser_session)]
) -> Response:
    if session:
        sessions.end(request.cookies[COOKIE])
        keycloak("logout", refresh_token=session.refresh_token)
    response = Response(status_code=204, headers={"HX-Redirect": "/"})
    response.delete_cookie(COOKIE)
    return response
