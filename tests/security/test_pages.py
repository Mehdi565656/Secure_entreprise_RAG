"""The pages: what each person sees, and what a hostile document can do to them."""

import re
from html import unescape

import psycopg
import pytest
from psycopg_pool import ConnectionPool

from secure_rag.api import main, routes, services
from secure_rag.auth.openfga import OpenFGA
from secure_rag.db.session import acting_as
from secure_rag.generation.prompt import ABSTAIN
from tests.security.test_api_access import Api, api
from tests.security.test_output import Tags
from tests.security.test_permissions import add, document, publish, tuples_of, world
from tests.security.test_tokens import token, verifier

__all__ = ["api", "verifier", "world"]  # fixtures

ADMIN = "redwood-eng-admin"
HOSTILE = "<img src=x onerror=alert(1)><script>alert(2)</script>{{ 7*7 }}\" onfocus='alert(3)"


def page(
    api: Api, path: str, user: str, method: str = "GET", tenant: str = "redwood", **form: str
) -> tuple[int, str]:
    headers = {"Authorization": f"Bearer {token(sub=user, tenant=tenant)}"}
    if method != "GET":
        headers["HX-Request"] = "true"
    response = api.client.request(
        method, path, headers=headers, data=form or None, follow_redirects=False
    )
    return response.status_code, response.text


def test_two_people_get_different_answers_to_the_same_question(
    api: Api,
    owner: psycopg.Connection,
    permissions: OpenFGA,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ours, theirs = document("department"), document("department", department="engineering")
    add(owner, [ours, theirs])
    publish(owner, permissions, [ours, theirs])

    def quote(_: object, __: str, prompt: str) -> str:
        return " ".join(re.findall(r"secret of [0-9a-f-]+", prompt)) + " [1]"

    monkeypatch.setattr(routes, "complete", quote)
    for user, own, other in (
        ("redwood-hr-1", ours, theirs),
        ("redwood-eng-1", theirs, ours),
    ):
        status, text = page(api, "/chat", user, "POST", question="What is the secret?")
        assert status == 200 and f"secret of {own.id}" in text and other.id not in text
        assert f'<a href="/documents/{own.id}">' in text and routes.NOTICE in text
        assert f"secret of {own.id}" in page(api, f"/documents/{own.id}", user)[1]
        assert page(api, f"/documents/{other.id}", user)[0] == 404
    status, text = page(api, "/chat", "redwood-legal-1", "POST", question="What is the secret?")
    assert status == 200 and ABSTAIN in unescape(text) and "Sources" not in text


def test_a_conversation_continues_and_stays_private(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    readable = document()
    add(owner, [readable])
    publish(owner, permissions, [readable])
    _, text = page(api, "/chat", "redwood-hr-1", "POST", question="First?", conversation_id="")
    found = re.search(r'name="conversation_id" value="([0-9a-f-]{36})"', text)
    assert found
    form = {"question": "Second?", "conversation_id": found[1]}
    assert page(api, "/chat", "redwood-hr-1", "POST", **form)[0] == 200
    assert "First?" in api.prompts[-1]
    assert page(api, "/chat", "redwood-eng-1", "POST", **form)[0] == 404


def test_forbidden_and_missing_documents_show_the_same_page(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    forbidden, foreign = document("restricted"), document(tenant="apex")
    add(owner, [forbidden, foreign])
    publish(owner, permissions, [forbidden, foreign])
    ids = [forbidden.id, foreign.id, "00000000-0000-7000-8000-000000000000", "x"]
    for prefix in ("/documents", "/manage"):
        answers = {page(api, f"{prefix}/{value}", "redwood-hr-1") for value in ids}
        assert len(answers) == 1 and answers.pop()[0] == 404


def assert_harmless(text: str) -> None:
    """Only our own tags, no inline script or style, and nothing from another server."""
    for tag, values in Tags(text).found:
        assert tag not in ("img", "iframe", "object", "style", "base", "svg"), tag
        assert not any(name.startswith("on") or name == "style" for name in values), values
        for name in ("src", "href", "action"):
            assert (values.get(name) or "/").startswith("/"), values
        if tag == "script":
            assert values["src"] == "/static/htmx.min.js"


def test_hostile_text_stays_text_on_every_page(
    api: Api,
    owner: psycopg.Connection,
    permissions: OpenFGA,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shared = document("department", department="engineering")
    add(owner, [shared])
    owner.execute("UPDATE documents SET title = %s, flags = '{instructions}'", (HOSTILE,))
    owner.execute("UPDATE chunks SET content = %s", (HOSTILE,))
    publish(owner, permissions, [shared])
    monkeypatch.setattr(routes, "complete", lambda *_: f"{HOSTILE} [1]")
    pages = [
        page(api, "/chat", ADMIN, "POST", question=HOSTILE),
        page(api, f"/documents/{shared.id}", ADMIN),
        page(api, "/manage", ADMIN),
        page(api, f"/manage/{shared.id}", ADMIN),
        page(api, "/chat", ADMIN),
        page(api, f"/manage?q={HOSTILE.replace('&', '')}", ADMIN),
        page(api, f"/{HOSTILE}", ADMIN),
        page(api, "/audit", "redwood-auditor"),
    ]
    assert [status for status, _ in pages] == [200, 200, 200, 200, 200, 200, 404, 200]
    for _, text in pages:
        assert_harmless(text)
    assert "looks like an attempt" in pages[1][1] and "&lt;img" in pages[1][1]


def test_an_admin_manages_titles_without_seeing_text(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, pool: ConnectionPool
) -> None:
    own = document("restricted", department="engineering")
    other = document("restricted")
    foreign = document("restricted", tenant="apex", department="engineering")
    add(owner, [own, other, foreign])
    publish(owner, permissions, [own, other, foreign])
    status, text = page(api, "/manage", ADMIN)
    assert status == 200 and f"Title {own.id}" in text
    assert other.id not in text and foreign.id not in text
    assert "No documents found" in page(api, "/manage?q=nothing", ADMIN)[1]
    status, text = page(api, f"/manage/{own.id}", ADMIN)
    assert status == 200 and f"Title {own.id}" in text and "secret of" not in text
    assert page(api, f"/documents/{own.id}", ADMIN)[0] == 404
    with acting_as(pool, "redwood", manages=["engineering"]) as connection:
        assert connection.execute("SELECT id::text FROM documents").fetchall() == [(own.id,)]
        assert connection.execute("SELECT 1 FROM chunks").fetchall() == []
    for user in ("redwood-eng-manager", "redwood-eng-1", "redwood-auditor", "redwood-no-access"):
        assert page(api, "/manage", user)[0] == 404
        assert page(api, f"/manage/{own.id}", user)[0] == 404


def test_grants_work_from_the_page(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    own = document("restricted", department="engineering")
    add(owner, [own])
    publish(owner, permissions, [own])
    path = f"/manage/{own.id}/grants"
    text = page(api, f"/manage/{own.id}", ADMIN)[1]
    offered = re.findall(r"<option>([^<]+)</option>", text)
    assert "user:redwood-hr-1" in offered and "group:redwood-payroll" in offered
    # Not themselves, not another company, and not an auditor.
    assert f"user:{ADMIN}" not in offered and "user:redwood-auditor" not in offered
    assert not any("apex" in name for name in offered)

    status, text = page(api, path, ADMIN, "POST", holder="group:redwood-payroll")
    assert status == 200 and "Revoke access of group:redwood-payroll" in text
    assert permissions.readable("redwood-hr-manager", [own.id])
    status, text = page(api, f"{path}/group:redwood-payroll", ADMIN, "DELETE")
    assert status == 200 and "Nobody" in text
    assert not permissions.readable("redwood-hr-manager", [own.id])

    for holder, expected in ((f"user:{ADMIN}", 403), ("user:apex-sales-1", 422), ("<b>", 422)):
        status, text = page(api, path, ADMIN, "POST", holder=holder)
        assert status == expected and "<" not in text  # one short message
    assert page(api, path, "redwood-eng-1", "POST", holder="user:redwood-hr-1")[0] == 404
    assert permissions.tuples_of(own.id) and set(permissions.tuples_of(own.id)) == {*tuples_of(own)}


def test_a_failed_service_shows_no_details_on_a_page(api: Api) -> None:
    with OpenFGA("http://127.0.0.1:1", "key-for-tests", "x") as down:
        main.app.dependency_overrides[services.get_permissions] = lambda: down
        status, text = page(api, "/chat", "redwood-hr-1")
    assert status == 503 and "Something is not working" in text
    assert "127.0.0.1" not in text and "key-for-tests" not in text
