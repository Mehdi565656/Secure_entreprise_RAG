"""Granting and revoking through the API, and the copy that follows, on real servers."""

from dataclasses import replace

import psycopg
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from psycopg_pool import ConnectionPool

from evals.oracle.access import Document
from evals.runners.permissions import compare
from secure_rag.api import main, services
from secure_rag.auth import outbox
from secure_rag.auth.openfga import OpenFGA, PermissionsUnavailable
from secure_rag.auth.outbox import change, copy_due
from secure_rag.auth.policy import Tuple, grant_tuple
from tests.security.test_api_access import Api, api
from tests.security.test_permissions import USERS, add, document, publish, world
from tests.security.test_tokens import verifier

__all__ = ["api", "verifier", "world"]  # fixtures

ADMIN = "redwood-eng-admin"
READER = "user:redwood-hr-1"
NOT_FOUND = (404, '{"detail":"Not found"}')
UNAVAILABLE = (503, '{"detail":"Service unavailable"}')
DONE = (204, "")


@pytest.fixture
def secret(world: None, owner: psycopg.Connection, permissions: OpenFGA) -> Document:
    """A restricted engineering document that nobody can read yet."""
    created = document("restricted", department="engineering")
    add(owner, [created])
    publish(owner, permissions, [created])
    return created


def rows(owner: psycopg.Connection, document: Document) -> set[str]:
    found = owner.execute(
        "SELECT principal_id FROM document_acl WHERE document_id = %s", (document.id,)
    )
    return {row[0] for row in found}


def pending(owner: psycopg.Connection) -> int:
    row = owner.execute("SELECT count(*) FROM permission_outbox WHERE status = 'pending'")
    return int((row.fetchone() or [0])[0])


# --- The normal course ---


@pytest.mark.parametrize("holder", [READER, "group:redwood-payroll"])
def test_a_grant_opens_a_document_and_a_revocation_closes_it_at_once(
    api: Api, owner: psycopg.Connection, worker: psycopg.Connection, permissions: OpenFGA,
    secret: Document, holder: str,
) -> None:  # fmt: skip
    path = f"/api/documents/{secret.id}"
    person = "redwood-hr-1" if holder == READER else "redwood-hr-manager"
    assert api.get(path, person) == NOT_FOUND

    assert api.send("POST", f"{path}/grants", ADMIN, {"principal_id": holder}) == DONE
    assert copy_due(worker, permissions) == 1
    assert rows(owner, secret) == {holder}
    assert api.get(path, person)[0] == 200

    assert api.send("DELETE", f"{path}/grants/{holder}", ADMIN) == DONE
    assert rows(owner, secret) == {holder}  # not copied yet, and still nothing gets out
    assert api.get(path, person) == NOT_FOUND
    api.chat("What is the secret?", person)
    assert api.prompts == [] and api.scorer.seen == []

    assert copy_due(worker, permissions) == 1
    assert rows(owner, secret) == set()
    assert copy_due(worker, permissions) == 0


CHANGES = st.lists(
    st.tuples(
        st.booleans(),
        st.integers(0, 3),
        st.sampled_from(
            [READER, "user:redwood-eng-1", "user:redwood-eng-contractor", "user:apex-sales-1"]
            + ["group:redwood-payroll", "group:redwood-incident-response", "group:apex-deal-desk"]
        ),
    ),
    min_size=1,
    max_size=12,
)


@settings(
    max_examples=10, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(changes=CHANGES)
def test_every_layer_matches_the_oracle_after_random_changes(
    world: None, owner: psycopg.Connection, worker: psycopg.Connection, pool: ConnectionPool,
    permissions: OpenFGA, changes: list[tuple[bool, int, str]],
) -> None:  # fmt: skip
    owner.execute("DELETE FROM documents")
    documents = [
        document("restricted"),
        document("restricted", project="redwood-kv-cache"),
        document("confidential"),
        document("restricted", tenant="apex"),
    ]
    add(owner, documents)
    publish(owner, permissions, documents)
    for adding, number, holder in changes:
        target = documents[number]
        tuples = [grant_tuple(target.id, holder)]
        if adding:
            change(pool, permissions, target.tenant, target.id, add=tuples)
            granted = target.granted | {holder}
        else:
            change(pool, permissions, target.tenant, target.id, remove=tuples)
            granted = target.granted - {holder}
        documents[number] = replace(target, granted=granted)
    by_id = {d.id: d for d in documents}
    for row in compare(owner, pool, permissions, USERS, by_id):
        assert not row["live_leaked"] and not row["live_hidden"], row  # before any copy
    copy_due(worker, permissions)
    for row in compare(owner, pool, permissions, USERS, by_id):
        assert not any(n for key, n in row.items() if key.endswith(("_leaked", "_hidden"))), row


def test_new_labels_replace_the_old_access(
    world: None, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    opened = document("public_internal")
    add(owner, [opened])
    publish(owner, permissions, [opened])
    assert permissions.readable("redwood-eng-1", [opened.id])
    publish(owner, permissions, [replace(opened, sensitivity="restricted")])
    assert not permissions.readable("redwood-eng-1", [opened.id])
    assert rows(owner, opened) == set()


# --- Who may change what ---


@pytest.mark.parametrize(
    "user",
    ["redwood-eng-1", "redwood-eng-manager", "redwood-executive", "redwood-sales-admin"]
    + ["redwood-eng-contractor", "redwood-auditor", "apex-eng-manager"],
)
def test_only_an_admin_of_the_department_may_change_grants(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, secret: Document, user: str
) -> None:
    before = permissions.tuples_of(secret.id)
    missing = "00000000-0000-7000-8000-000000000000"
    for document_id in (secret.id, missing, "x"):
        path = f"/api/documents/{document_id}/grants"
        tenant = USERS[user].tenant
        assert api.send("POST", path, user, {"principal_id": READER}, tenant) == NOT_FOUND
        assert api.send("DELETE", f"{path}/{READER}", user, tenant=tenant) == NOT_FOUND
    assert permissions.tuples_of(secret.id) == before
    assert pending(owner) == 0


def test_an_admin_of_one_department_cannot_reach_another_tenant(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    foreign = document("restricted", tenant="apex", department="engineering")
    add(owner, [foreign])
    publish(owner, permissions, [foreign])
    path = f"/api/documents/{foreign.id}/grants"
    assert api.send("POST", path, ADMIN, {"principal_id": READER}) == NOT_FOUND
    # Not even if a wrong tuple named the other tenant's admin.
    permissions.write([Tuple(f"user:{ADMIN}", "admin", "department:apex/engineering")])
    assert api.send("POST", path, ADMIN, {"principal_id": READER}) == NOT_FOUND


def test_an_admin_cannot_grant_access_to_themselves(
    api: Api, permissions: OpenFGA, secret: Document
) -> None:
    permissions.write([Tuple(f"user:{ADMIN}", "member", "group:redwood-payroll")])
    for holder in (f"user:{ADMIN}", "group:redwood-payroll"):
        path = f"/api/documents/{secret.id}/grants"
        assert api.send("POST", path, ADMIN, {"principal_id": holder})[0] == 403
    assert not permissions.readable(ADMIN, [secret.id])


@pytest.mark.parametrize(
    "holder",
    ["user:nobody", "user:apex-sales-1", "group:nothing", "group:apex-payroll"]
    + ["user:*", "user:redwood-auditor", "tenant:redwood", "group:redwood-payroll#member", ""],
)
def test_a_grant_needs_a_known_holder_of_the_same_tenant(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, secret: Document, holder: str
) -> None:
    before = permissions.tuples_of(secret.id)
    path = f"/api/documents/{secret.id}/grants"
    assert api.send("POST", path, ADMIN, {"principal_id": holder})[0] == 422
    assert permissions.tuples_of(secret.id) == before
    assert pending(owner) == 0


@pytest.mark.parametrize("sensitivity", ["public_internal", "department"])
def test_an_open_document_accepts_no_grants(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, sensitivity: str
) -> None:
    opened = document(sensitivity, department="engineering")
    add(owner, [opened])
    publish(owner, permissions, [opened])
    path = f"/api/documents/{opened.id}/grants"
    assert api.send("POST", path, ADMIN, {"principal_id": READER})[0] == 409


def test_only_a_grant_can_be_revoked(api: Api, permissions: OpenFGA, secret: Document) -> None:
    before = permissions.tuples_of(secret.id)
    path = f"/api/documents/{secret.id}/grants"
    for principal in (READER, "tenant:redwood", "department:redwood%2Fengineering", "x"):
        assert api.send("DELETE", f"{path}/{principal}", ADMIN)[0] == 404
    assert permissions.tuples_of(secret.id) == before


# --- Failures ---


def test_a_failed_change_is_reported_and_changes_nothing(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, secret: Document,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    before = permissions.tuples_of(secret.id)

    def fail(*_: object) -> None:
        raise PermissionsUnavailable("test")

    monkeypatch.setattr(permissions, "write", fail)
    path = f"/api/documents/{secret.id}/grants"
    assert api.send("POST", path, ADMIN, {"principal_id": READER}) == UNAVAILABLE
    assert permissions.tuples_of(secret.id) == before

    down = OpenFGA("http://127.0.0.1:1", "key-for-tests", "x")
    main.app.dependency_overrides[services.get_permissions] = lambda: down
    assert api.send("POST", path, ADMIN, {"principal_id": READER}) == UNAVAILABLE
    assert api.send("DELETE", f"{path}/{READER}", ADMIN) == UNAVAILABLE


def test_a_stop_right_after_the_change_only_delays_the_copy(
    owner: psycopg.Connection, worker: psycopg.Connection, pool: ConnectionPool,
    permissions: OpenFGA, secret: Document, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    announce = outbox._announce

    def only_the_first(pool: ConnectionPool, tenant: str, document: str, delay: int) -> None:
        if delay == 0:
            raise psycopg.OperationalError
        announce(pool, tenant, document, delay)

    monkeypatch.setattr(outbox, "_announce", only_the_first)
    change(pool, permissions, "redwood", secret.id, add=[grant_tuple(secret.id, READER)])
    assert copy_due(worker, permissions) == 0 and pending(owner) == 1
    owner.execute("UPDATE permission_outbox SET due_at = now()")  # a minute later
    assert copy_due(worker, permissions) == 1
    assert rows(owner, secret) == {READER}


def test_a_change_made_during_a_copy_is_copied_again(
    owner: psycopg.Connection, worker: psycopg.Connection, pool: ConnectionPool,
    permissions: OpenFGA, secret: Document, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    change(pool, permissions, "redwood", secret.id, add=[grant_tuple(secret.id, READER)])
    read = permissions.tuples_of

    def read_then_revoke(document: str) -> list[Tuple]:
        old = read(document)
        monkeypatch.setattr(permissions, "tuples_of", read)
        change(pool, permissions, "redwood", document, remove=[grant_tuple(document, READER)])
        return old

    monkeypatch.setattr(permissions, "tuples_of", read_then_revoke)
    copy_due(worker, permissions)
    assert rows(owner, secret) == {READER}  # the old state
    assert copy_due(worker, permissions) == 1
    assert rows(owner, secret) == set()


def test_one_bad_document_does_not_hold_up_the_others(
    owner: psycopg.Connection, worker: psycopg.Connection, pool: ConnectionPool,
    permissions: OpenFGA, secret: Document,
) -> None:  # fmt: skip
    bad = document("restricted")
    add(owner, [bad])
    # OpenFGA names a tenant that PostgreSQL does not know for this document.
    permissions.write([Tuple("tenant:apex", "tenant", f"document:{bad.id}")])
    for target in (bad, secret):
        change(pool, permissions, "redwood", target.id, add=[grant_tuple(target.id, READER)])
    assert copy_due(worker, permissions) == 1
    assert rows(owner, secret) == {READER} and rows(owner, bad) == set()


# --- The database roles ---


@pytest.mark.parametrize("table", ["documents", "chunks", "users", "messages", "message_sources"])
def test_the_worker_cannot_read_documents_or_people(worker: psycopg.Connection, table: str) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        worker.execute(psycopg.sql.SQL("SELECT 1 FROM {}").format(psycopg.sql.Identifier(table)))


def test_the_app_cannot_announce_changes_for_another_tenant(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    foreign = document("restricted", tenant="apex")
    add(owner, [foreign])
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        change(pool, permissions, "redwood", foreign.id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), pool.connection() as connection:
        connection.execute(
            "INSERT INTO permission_outbox (tenant_id, document_id, due_at)"
            " VALUES ('apex', %s, now())",
            (foreign.id,),
        )
