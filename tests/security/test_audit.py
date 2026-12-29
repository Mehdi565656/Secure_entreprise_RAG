"""The audit log: complete, unchangeable, and free of anything a person wrote."""

import hashlib
import json
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from psycopg_pool import ConnectionPool

from secure_rag.api import routes
from secure_rag.audit.log import record
from secure_rag.auth.openfga import OpenFGA
from secure_rag.db.session import acting_as
from tests.security.test_api_access import Api, api
from tests.security.test_permissions import add, document, publish, world
from tests.security.test_tokens import token, verifier

__all__ = ["api", "verifier", "world"]  # fixtures

ADMIN = "redwood-eng-admin"
CANARY = "CANARY-5f0e8a52-6f0b-4c1d-9a63-1f2e3d4c5b6a"


def events(owner: psycopg.Connection) -> list[tuple[Any, ...]]:
    return owner.execute(
        "SELECT user_id, event_type, decision, document_ids::text[], target"
        " FROM audit_events ORDER BY id"
    ).fetchall()


def test_every_action_is_recorded_without_any_text(
    api: Api,
    owner: psycopg.Connection,
    permissions: OpenFGA,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    open_one = document()
    secret = document("restricted", department="engineering")
    add(owner, [open_one, secret])
    owner.execute("UPDATE documents SET title = %s", (f"Title {CANARY}",))
    owner.execute("UPDATE chunks SET content = %s", (f"Text {CANARY}",))
    publish(owner, permissions, [open_one, secret])
    monkeypatch.setattr(routes, "complete", lambda *_: f"Answer {CANARY} [1]")
    user, grants = "redwood-hr-1", f"/api/documents/{secret.id}/grants"

    api.chat(f"Question {CANARY}", user)
    api.chat(f"Question {CANARY}", "redwood-no-access")
    api.get(f"/api/documents/{open_one.id}", user)
    api.get(f"/api/documents/{secret.id}", user)
    api.send("POST", grants, user, {"principal_id": f"user:{user}"})
    api.send("POST", grants, ADMIN, {"principal_id": f"user:{ADMIN}"})
    api.send("POST", grants, ADMIN, {"principal_id": f"user:{user}"})
    api.send("DELETE", f"{grants}/user:{user}", ADMIN)
    api.send("DELETE", f"/api/documents/{open_one.id}", user)
    api.send("DELETE", f"/api/documents/{secret.id}", ADMIN)
    headers = {"Authorization": f"Bearer {token(sub=user)}"}
    for department in ("hr", "sales"):
        files = {"file": (f"{CANARY}.md", CANARY.encode())}
        api.client.post(
            "/api/documents", headers=headers, data={"department": department}, files=files
        )
    api.get("/api/audit", user)

    found = events(owner)
    upload = found[10][4]
    assert upload.startswith("upload:")
    assert found == [
        (user, "chat", "answered", [open_one.id], None),
        ("redwood-no-access", "chat", "no_answer", [], None),
        (user, "open_document", "allowed", [open_one.id], None),
        (user, "open_document", "denied", [secret.id], None),
        (user, "manage", "denied", [secret.id], None),
        (ADMIN, "grant", "denied", [secret.id], f"user:{ADMIN}"),
        (ADMIN, "grant", "allowed", [secret.id], f"user:{user}"),
        (ADMIN, "revoke", "allowed", [secret.id], f"user:{user}"),
        (user, "delete", "denied", [open_one.id], None),
        (ADMIN, "delete", "allowed", [secret.id], None),
        (user, "upload", "allowed", [], upload),
        (user, "upload", "denied", [], None),
        (user, "audit", "denied", [], None),
    ]
    stored = owner.execute("SELECT audit_events::text FROM audit_events").fetchall()
    shown = api.get("/api/audit", "redwood-auditor")
    assert shown[0] == 200 and len(json.loads(shown[1])) == len(found)
    page = api.client.get(
        "/audit", headers={"Authorization": f"Bearer {token(sub='redwood-auditor')}"}
    )
    assert page.status_code == 200 and open_one.id in page.text
    for output in (str(stored), shown[1], page.text, caplog.text):
        for text in (CANARY, "Question", "Answer", "Text "):
            assert text not in output.replace('<th scope="col">Question</th>', "").replace(
                "Questions appear", ""
            )


def test_a_model_failure_is_recorded_with_the_documents_it_was_given(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, monkeypatch: pytest.MonkeyPatch
) -> None:
    readable = document()
    add(owner, [readable])
    publish(owner, permissions, [readable])

    def fail(*_: object) -> str:
        raise psycopg.OperationalError

    monkeypatch.setattr(routes, "complete", fail)
    assert api.chat("What?", "redwood-hr-1")[0] == 503
    assert events(owner) == [("redwood-hr-1", "chat", "failed", [readable.id], None)]


def test_equal_questions_get_equal_codes_that_need_the_key(
    api: Api, owner: psycopg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    for question in ("What is it?", " What is it? ", "Something else"):
        api.chat(question, "redwood-hr-1")
    codes = [code for (code,) in owner.execute("SELECT query_hash FROM audit_events ORDER BY id")]
    assert codes[0] == codes[1] != codes[2]
    assert hashlib.sha256(b"What is it?").hexdigest() not in codes


def test_without_a_record_nothing_is_shown_or_changed(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    open_one = document()
    secret = document("restricted", department="engineering")
    add(owner, [open_one, secret])
    publish(owner, permissions, [open_one, secret])
    before = permissions.tuples_of(secret.id)
    owner.execute("REVOKE INSERT ON audit_events FROM secure_rag_app")
    try:
        body = {"principal_id": "user:redwood-hr-1"}
        answers = [
            api.chat("What is the secret?", "redwood-hr-1"),
            api.get(f"/api/documents/{open_one.id}", "redwood-hr-1"),
            api.send("POST", f"/api/documents/{secret.id}/grants", ADMIN, body),
            api.send("DELETE", f"/api/documents/{secret.id}", ADMIN),
        ]
    finally:
        owner.execute("GRANT INSERT ON audit_events TO secure_rag_app")
    assert set(answers) == {(503, '{"detail":"Service unavailable"}')}
    assert permissions.tuples_of(secret.id) == before
    for table in ("messages", "ingestion_jobs"):
        query = psycopg.sql.SQL("SELECT 1 FROM {}").format(psycopg.sql.Identifier(table))
        assert owner.execute(query).fetchall() == []


def test_only_an_auditor_reads_the_log_and_only_of_their_tenant(
    api: Api, owner: psycopg.Connection, pool: ConnectionPool
) -> None:
    record(pool, "redwood", "redwood-hr-1", "sign_in", "allowed")
    record(pool, "apex", "apex-sales-1", "sign_in", "allowed")
    ours = json.loads(api.get("/api/audit", "redwood-auditor")[1])
    theirs = json.loads(api.get("/api/audit", "apex-auditor", "apex")[1])
    assert [e["user_id"] for e in ours] == ["redwood-hr-1"]
    assert [e["user_id"] for e in theirs] == ["apex-sales-1"]
    for user in ("redwood-executive", "redwood-eng-admin", "redwood-hr-manager"):
        assert api.get("/api/audit", user)[0] == 403
    # Without the auditor setting the database shows nothing, whatever the code does.
    with acting_as(pool, "redwood", user="redwood-hr-1") as connection:
        assert connection.execute("SELECT 1 FROM audit_events").fetchall() == []


def test_the_log_is_read_in_pages(
    api: Api, pool: ConnectionPool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(routes, "EVENTS_PER_PAGE", 2)
    for _ in range(3):
        record(pool, "redwood", "redwood-hr-1", "sign_in", "allowed")
    first = json.loads(api.get("/api/audit", "redwood-auditor")[1])
    rest = json.loads(api.get(f"/api/audit?before={first[-1]['id']}", "redwood-auditor")[1])
    assert (len(first), len(rest)) == (2, 1)
    assert len({e["id"] for e in first + rest}) == 3


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_events SET decision = 'allowed'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
        "ALTER TABLE audit_events DISABLE ROW LEVEL SECURITY",
    ],
)
def test_the_application_can_only_add(world: None, pool: ConnectionPool, statement: str) -> None:
    record(pool, "redwood", "redwood-hr-1", "sign_in", "allowed")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with acting_as(pool, "redwood", user="redwood-hr-1", auditor=True) as connection:
            connection.execute(statement)


def test_the_table_refuses_text_and_false_names(world: None, pool: ConnectionPool) -> None:
    with pytest.raises(psycopg.errors.CheckViolation):
        record(
            pool, "redwood", "redwood-hr-1", "grant", "allowed", [str(uuid4())], "a free sentence"
        )
    for tenant, user in (("redwood", "redwood-hr-manager"), ("apex", "redwood-hr-1")):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with acting_as(pool, "redwood", user="redwood-hr-1") as connection:
                connection.execute(
                    "INSERT INTO audit_events (tenant_id, user_id, event_type, decision)"
                    " VALUES (%s, %s, 'chat', 'answered')",
                    (tenant, user),
                )
