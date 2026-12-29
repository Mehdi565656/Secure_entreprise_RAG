"""Who is signed in through a browser. The browser holds a random cookie and never a token."""

import secrets
import time
from collections.abc import Callable
from threading import Lock
from typing import NamedTuple

from fastapi import HTTPException, Request

from secure_rag.auth.tokens import Claims

COOKIE = "session"
CSRF_HEADER = "X-CSRF-Token"
SESSION_SECONDS = 3600
SESSIONS_PER_USER = 10


class Session(NamedTuple):
    claims: Claims  # from a verified token
    csrf: str
    refresh_token: str  # only used to sign out of Keycloak
    expires: float


class Sessions:
    """shortcut: kept in this process, move them to PostgreSQL if the app runs more than one.

    A restart ends every session. Keycloak then signs people in again without asking.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = Lock()

    def start(self, claims: Claims, refresh_token: str) -> str:
        """The new cookie value. It is never one that the browser sent."""
        key, now = secrets.token_urlsafe(32), self.clock()
        with self._lock:
            kept = {k: s for k, s in self._sessions.items() if s.expires > now}
            own = [k for k, s in kept.items() if s.claims == claims]
            for old in own[: max(0, len(own) - SESSIONS_PER_USER + 1)]:
                del kept[old]
            csrf = secrets.token_urlsafe(32)
            kept[key] = Session(claims, csrf, refresh_token, now + SESSION_SECONDS)
            self._sessions = kept
        return key

    def find(self, key: str) -> Session | None:
        session = self._sessions.get(key)
        return session if session and session.expires > self.clock() else None

    def end(self, key: str) -> None:
        with self._lock:
            self._sessions.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._sessions = {}


sessions = Sessions()


def browser_session(request: Request) -> Session | None:
    """The session behind the cookie. Anything that changes state must also prove its origin.

    Browsers send cookies along with requests that other sites start. Other sites cannot read the
    token in our pages, so they cannot send this header.
    """
    session = sessions.find(request.cookies.get(COOKIE, ""))
    if session and request.method not in ("GET", "HEAD"):
        sent = request.headers.get(CSRF_HEADER, "")
        if not secrets.compare_digest(sent.encode(), session.csrf.encode()):
            raise HTTPException(403, "This page is out of date. Please reload it.")
    return session
