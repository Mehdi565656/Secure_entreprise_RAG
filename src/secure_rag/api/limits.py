"""Size and rate limits (S23), and headers that stop a browser from loading remote content (S18)."""

import time
from collections import defaultdict, deque
from collections.abc import Callable
from threading import Lock
from typing import Annotated

from fastapi import Depends, HTTPException
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from secure_rag.api.services import User, current_user
from secure_rag.ingestion.parse import MAX_FILE

MAX_BODY = MAX_FILE + 100_000  # the file and the other form fields
QUESTIONS_PER_MINUTE = 10
CHANGES_PER_MINUTE = 20
WINDOW_SECONDS = 60

HEADERS = {
    # The pages load only our own script and style, and talk only to this server.
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self';"
    " connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class _TooLarge(Exception):
    pass


class SafeHttp:
    """Refuses a body over MAX_BODY while it arrives, and adds HEADERS to every response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        size = 0
        started = refused = False

        async def counted() -> Message:
            nonlocal size, refused
            message = await receive()
            size += len(message.get("body", b""))
            if size > MAX_BODY:
                refused = True
                raise _TooLarge
            return message

        async def with_headers(message: Message) -> None:
            nonlocal started
            if refused and not started:
                return  # the framework may turn _TooLarge into its own error
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                for name, value in HEADERS.items():
                    headers[name] = value
            await send(message)

        try:
            await self.app(scope, counted, with_headers)
        except _TooLarge:
            pass
        if refused and not started:
            refused = False
            await with_headers(
                {
                    "type": "http.response.start",
                    "status": 413,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await with_headers({"type": "http.response.body", "body": b'{"detail":"Too large"}'})


class RateLimit:
    """At most `limit` requests per user in any window.

    shortcut: counts in this process only, move it to PostgreSQL if the app runs more than one.
    """

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.clock = limit, clock
        self._times: defaultdict[User, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def __call__(self, user: Annotated[User, Depends(current_user)]) -> None:
        now = self.clock()
        with self._lock:
            times = self._times[user]
            while times and times[0] <= now - WINDOW_SECONDS:
                times.popleft()
            if len(times) >= self.limit:
                wait = int(times[0] + WINDOW_SECONDS - now) + 1
                raise HTTPException(429, "Too many requests", {"Retry-After": str(wait)})
            times.append(now)


questions = RateLimit(QUESTIONS_PER_MINUTE)
changes = RateLimit(CHANGES_PER_MINUTE)
