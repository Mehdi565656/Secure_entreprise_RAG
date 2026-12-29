"""Browser sign-in: whose session it is, how it ends, and requests that other sites start (F1)."""

import base64
import hashlib
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import psycopg
import pytest
from fastapi.testclient import TestClient

from secure_rag.api import main, signin
from secure_rag.auth.sessions import SESSION_SECONDS, SESSIONS_PER_USER, Sessions, sessions
from secure_rag.auth.tokens import Claims
from tests.security.test_api_access import Api, api
from tests.security.test_permissions import world
from tests.security.test_tokens import OTHER_KEY, token, verifier

__all__ = ["api", "verifier", "world"]  # fixtures


class Keycloak:
    """Stands in for the server's own requests to Keycloak."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.answer: dict[str, Any] | None = {}

    def __call__(self, action: str, **form: str) -> dict[str, Any] | None:
        self.calls.append((action, form))
        return self.answer if action == "token" else {}


@pytest.fixture
def keycloak(monkeypatch: pytest.MonkeyPatch) -> Iterator[Keycloak]:
    stand_in = Keycloak()
    monkeypatch.setattr(signin, "keycloak", stand_in)
    yield stand_in


def sign_in(
    client: TestClient, keycloak: Keycloak, user: str, tenant: str = "redwood", **changes: Any
) -> httpx2.Response:
    access = token(**{"sub": user, "tenant": tenant, **changes})
    keycloak.answer = {"access_token": access, "refresh_token": "refresh-secret"}
    sent = client.get("/login", follow_redirects=False)
    state = parse_qs(urlsplit(sent.headers["location"]).query)["state"][0]
    path = f"/auth/callback?code=c&state={state}"
    return client.get(path, follow_redirects=False)


def test_a_sign_in_uses_pkce_and_gives_the_browser_no_token(api: Api, keycloak: Keycloak) -> None:
    sent = api.client.get("/login", follow_redirects=False)
    query = parse_qs(urlsplit(sent.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"] and query["response_type"] == ["code"]

    keycloak.answer = {"access_token": token(), "refresh_token": "refresh-secret"}
    path = f"/auth/callback?code=c&state={query['state'][0]}"
    done = api.client.get(path, follow_redirects=False)
    assert (done.status_code, done.headers["location"]) == (303, "/chat")
    action, form = keycloak.calls[-1]
    assert action == "token" and len(form["code_verifier"]) >= 43
    digest = hashlib.sha256(form["code_verifier"].encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == query["code_challenge"][0]

    cookie = next(c for c in done.headers.get_list("set-cookie") if c.startswith("session="))
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie
    page = api.client.get("/chat")
    assert page.status_code == 200 and "redwood-hr-1" in page.text
    for output in (str(done.headers), done.text, page.text):
        assert "refresh-secret" not in output and "eyJ" not in output


@pytest.mark.parametrize("query", ["", "code=c", "state=x", "code=c&state=", "code=c&state=%C3%A9"])
def test_an_answer_that_this_browser_did_not_ask_for_is_refused(
    api: Api, keycloak: Keycloak, query: str
) -> None:
    keycloak.answer = {"access_token": token(), "refresh_token": "r"}
    path = f"/auth/callback?{query}"
    assert api.client.get(path, follow_redirects=False).status_code == 400  # no cookie at all
    api.client.get("/login", follow_redirects=False)
    refused = api.client.get(path, follow_redirects=False)
    assert refused.status_code == 400 and "session=" not in str(refused.headers)
    assert keycloak.calls == []


@pytest.mark.parametrize(
    "changes",
    [{"key": OTHER_KEY}, {"aud": "secure-rag-web"}, {"exp": 1}, {"tenant": None}],
    ids=str,
)
def test_a_wrong_token_starts_no_session(
    api: Api, keycloak: Keycloak, changes: dict[str, Any]
) -> None:
    refused = sign_in(api.client, keycloak, "redwood-hr-1", **changes)
    assert refused.status_code == 400 and "session=" not in str(refused.headers)
    keycloak.answer = None  # Keycloak refuses the code
    api.client.get("/login", follow_redirects=False)
    assert api.client.get("/chat", follow_redirects=False).status_code == 303


def test_an_account_without_a_user_is_refused_and_signed_out(api: Api, keycloak: Keycloak) -> None:
    refused = sign_in(api.client, keycloak, "stranger")
    assert refused.status_code == 403 and "session=" not in str(refused.headers)
    assert keycloak.calls[-1] == ("logout", {"refresh_token": "refresh-secret"})


def test_removing_a_user_ends_their_session_at_once(
    api: Api, keycloak: Keycloak, owner: psycopg.Connection
) -> None:
    sign_in(api.client, keycloak, "redwood-eng-leaver")
    assert api.client.get("/chat").status_code == 200
    owner.execute("UPDATE users SET status = 'removed' WHERE id = 'redwood-eng-leaver'")
    gone = api.client.get("/chat", follow_redirects=False)
    assert (gone.status_code, gone.headers["location"]) == (303, "/login")


def test_signing_out_ends_the_session_here_and_at_keycloak(api: Api, keycloak: Keycloak) -> None:
    sign_in(api.client, keycloak, "redwood-hr-1")
    key = api.client.cookies["session"]
    found = sessions.find(key)
    assert found
    done = api.client.post("/logout", headers={"X-CSRF-Token": found.csrf})
    assert (done.status_code, done.headers["HX-Redirect"]) == (204, "/")
    assert keycloak.calls[-1][0] == "logout"
    api.client.cookies.set("session", key)  # a copy of the old cookie
    assert api.client.get("/chat", follow_redirects=False).status_code == 303


def test_a_new_sign_in_never_reuses_a_cookie(api: Api, keycloak: Keycloak) -> None:
    api.client.cookies.set("session", "chosen-by-an-attacker")
    sign_in(api.client, keycloak, "redwood-hr-1")
    assert sessions.find("chosen-by-an-attacker") is None


def routes_of(method: str) -> list[str]:
    return [
        path.replace("{principal_id}", "user:redwood-hr-1").replace(
            "{document_id}", "00000000-0000-7000-8000-000000000000"
        )
        for path, methods in main.app.openapi()["paths"].items()
        if method.lower() in methods
    ]


def test_no_other_site_can_change_anything_with_our_cookie(api: Api, keycloak: Keycloak) -> None:
    """Every route that changes something, including those that are added later."""
    sign_in(api.client, keycloak, "redwood-eng-admin")
    paths = [(m, p) for m in ("POST", "PUT", "PATCH", "DELETE") for p in routes_of(m)]
    assert len(paths) >= 9
    for method, path in paths:
        for sent in ("", "guess", "0" * 43):
            headers = {"X-CSRF-Token": sent}
            assert api.client.request(method, path, headers=headers).status_code == 403, path


def test_every_page_needs_a_session(api: Api) -> None:
    public = {"/", "/login", "/auth/callback", "/health"}
    paths = set(routes_of("GET")) - public
    assert len(paths) >= 8
    for path in paths:
        response = api.client.get(path, follow_redirects=False)
        expected = 401 if path.startswith("/api/") else 303
        assert response.status_code == expected, path
    # An open page is told to go to the sign-in page.
    partial = api.client.post("/chat", data={"question": "x"}, headers={"HX-Request": "true"})
    assert (partial.status_code, partial.headers["HX-Redirect"]) == (401, "/login")


def test_sessions_end_and_do_not_pile_up() -> None:
    now = 0.0
    store = Sessions(clock=lambda: now)
    claims = Claims("s", "t")
    first = store.start(claims, "")
    other = store.start(Claims("other", "t"), "")
    keys = [store.start(claims, "") for _ in range(SESSIONS_PER_USER)]
    assert store.find(first) is None and store.find(other) and all(map(store.find, keys))
    now = SESSION_SECONDS
    assert not any(map(store.find, [other, *keys]))
