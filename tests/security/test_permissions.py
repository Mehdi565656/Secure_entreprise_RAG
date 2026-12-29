"""Row-level security and OpenFGA against the independent oracle, on real servers."""

import json
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from psycopg_pool import ConnectionPool
from testcontainers.core.container import DockerContainer

from evals.oracle.access import Document, User, can_read, load_documents, load_users
from evals.runners.permissions import compare, load_company, publish_labels, read_labels
from secure_rag.audit.log import record
from secure_rag.auth.openfga import OpenFGA, PermissionsUnavailable
from secure_rag.auth.policy import (
    Tuple,
    document_principals,
    document_tuples,
    user_principals,
    user_tuples,
)
from secure_rag.db.session import acting_as
from secure_rag.retrieval.authorized import retrieve
from tests.security.test_access_oracle import RULES

USERS = load_users(Path("data/permissions/company.json"))
VECTOR = [1.0] + [0.0] * 383
TENANTS = ["redwood", "apex"]
DEPARTMENTS = ["engineering", "sales", "hr", "finance", "legal", "support", "leadership"]
PROJECTS = ["", "redwood-billing", "redwood-kv-cache", "redwood-compliance", "apex-titan"]
GROUPS = sorted({group for user in USERS.values() for group in user.groups})
SENSITIVITIES = ["public_internal", "department", "confidential", "restricted"]
GRANTS = st.frozensets(
    st.sampled_from([f"user:{u}" for u in USERS] + [f"group:{g}" for g in GROUPS]), max_size=4
)
# Project and grants may even name another tenant. Nothing may cross tenants anyway.
DOCUMENTS = st.builds(
    Document,
    id=st.uuids().map(str),
    tenant=st.sampled_from(TENANTS),
    department=st.sampled_from(DEPARTMENTS),
    project=st.sampled_from(PROJECTS),
    sensitivity=st.sampled_from(SENSITIVITIES),
    granted=GRANTS,
)
PEOPLE = st.builds(
    User,
    id=st.sampled_from(sorted(USERS)),
    tenant=st.sampled_from(TENANTS),
    department=st.sampled_from(DEPARTMENTS),
    role=st.sampled_from(
        ["employee", "manager", "department_admin", "executive", "contractor", "security_auditor"]
        + ["unknown"]
    ),
    projects=st.frozensets(st.sampled_from(PROJECTS[1:]), max_size=3),
    groups=st.frozensets(st.sampled_from(GROUPS), max_size=3),
    active=st.just(True),
)


def tuples_of(document: Document) -> list[Tuple]:
    return document_tuples(
        document.id,
        document.tenant,
        document.department,
        document.project,
        document.sensitivity,
        document.granted,
    )


def add(owner: psycopg.Connection, documents: Sequence[Document]) -> None:
    """Rows only. Permissions are published separately."""
    for d in documents:
        owner.execute(
            "INSERT INTO documents (id, tenant_id, source_id, source_type, title, owner_department,"
            " sensitivity, trust_level, content_hash)"
            " VALUES (%s, %s, %s, 'test', %s, %s, %s, 'normal', '')",
            (d.id, d.tenant, d.id, f"Title {d.id}", d.department, d.sensitivity),
        )
        owner.execute(
            "INSERT INTO chunks (tenant_id, document_id, ordinal, content, embedding,"
            " search_vector) VALUES (%s, %s, 0, %s, %s::vector, to_tsvector('english', %s))",
            (d.tenant, d.id, f"secret of {d.id}", str(VECTOR), "secret"),
        )


def publish(owner: psycopg.Connection, permissions: OpenFGA, documents: Sequence[Document]) -> None:
    labels = [
        {
            "tenant": d.tenant,
            "doc_id": d.id,
            "owner_department": d.department,
            "project": d.project,
            "sensitivity": d.sensitivity,
            "grants": " ".join(d.granted),
        }
        for d in documents
    ]
    publish_labels(owner, permissions, labels)


@pytest.fixture
def world(owner: psycopg.Connection, permissions: OpenFGA) -> None:
    load_company(owner, permissions)


def document(sensitivity: str = "public_internal", **changes: str) -> Document:
    values = {"tenant": "redwood", "department": "hr", "project": "", **changes}
    return Document(id=str(uuid4()), sensitivity=sensitivity, granted=frozenset(), **values)


class Scorer:
    """Stands in for the reranker and records every text it is shown."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def __call__(self, _: str, texts: Sequence[str]) -> list[float]:
        self.seen += texts
        return [0.0] * len(texts)


def ask(pool: ConnectionPool, permissions: OpenFGA, user: str, scorer: Scorer) -> set[str]:
    chunks = retrieve(
        pool, permissions, user, USERS[user].tenant, "secret", VECTOR, scorer, lambda _: 1
    )
    return {str(chunk.document_id) for chunk in chunks}


# --- The rules ---


@settings(max_examples=2000)
@given(user=PEOPLE, document=DOCUMENTS)
def test_the_projection_rules_match_the_oracle(user: User, document: Document) -> None:
    memberships = user_tuples(
        user.id, user.tenant, user.department, user.role, user.projects, user.groups
    )
    held = user_principals(user.id, user.tenant, memberships)
    listed = document_principals(tuples_of(document))
    allowed = user.tenant == document.tenant and not held.isdisjoint(listed)
    assert allowed == can_read(user, document)


@RULES
def test_openfga_follows_every_access_rule(
    world: None, permissions: OpenFGA, user: str, document: Document, allowed: bool
) -> None:
    permissions.write(tuples_of(document))
    assert bool(permissions.readable(user, [document.id])) is allowed


@settings(
    max_examples=15, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(documents=st.lists(DOCUMENTS, min_size=1, max_size=40, unique_by=lambda d: d.id))
def test_every_layer_matches_the_oracle_on_random_documents(
    world: None,
    owner: psycopg.Connection,
    pool: ConnectionPool,
    permissions: OpenFGA,
    documents: list[Document],
) -> None:
    owner.execute("DELETE FROM documents")
    add(owner, documents)
    publish(owner, permissions, documents)
    rows = compare(owner, pool, permissions, USERS, {d.id: d for d in documents})
    for row in rows:
        assert not any(n for key, n in row.items() if key.endswith(("_leaked", "_hidden"))), row


def test_every_layer_matches_the_oracle_on_the_tiny_labels(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    documents = load_documents(Path("data/permissions/tiny/labels.csv"))
    owner.cursor().executemany(
        "INSERT INTO documents (tenant_id, source_id, source_type, title, owner_department,"
        " sensitivity, trust_level, content_hash)"
        " VALUES (%s, %s, 'test', 'T', %s, %s, 'normal', '')",
        [(d.tenant, d.id, d.department, d.sensitivity) for d in documents.values()],
    )
    owner.execute(
        "INSERT INTO chunks (tenant_id, document_id, ordinal, content, embedding, search_vector)"
        " SELECT tenant_id, id, 0, 'x', %s::vector, '' FROM documents",
        (str(VECTOR),),
    )
    publish_labels(owner, permissions, read_labels("tiny"))
    rows = compare(owner, pool, permissions, USERS, documents)
    assert len(rows) == 25
    assert sum(row["expected"] for row in rows) > 1000  # the comparison is not empty
    for row in rows:
        assert not any(n for key, n in row.items() if key.endswith(("_leaked", "_hidden"))), row


# --- The search path ---


def test_a_stale_projection_exposes_nothing(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    kept, revoked = document(), document()
    add(owner, [kept, revoked])
    publish(owner, permissions, [kept, revoked])
    permissions.delete(tuples_of(revoked))  # `document_acl` still lists it

    scorer = Scorer()
    assert ask(pool, permissions, "redwood-hr-1", scorer) == {kept.id}
    assert scorer.seen and not any(revoked.id in text for text in scorer.seen)


def test_a_stale_projection_may_hide_a_document(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    hidden = document()
    add(owner, [hidden])
    permissions.write(tuples_of(hidden))  # not yet in `document_acl`
    assert ask(pool, permissions, "redwood-hr-1", Scorer()) == set()


def test_access_removed_during_reranking_never_reaches_the_prompt(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    kept, revoked = document(), document()
    add(owner, [kept, revoked])
    publish(owner, permissions, [kept, revoked])

    class RevokingScorer(Scorer):
        def __call__(self, question: str, texts: Sequence[str]) -> list[float]:
            permissions.delete(tuples_of(revoked))
            return super().__call__(question, texts)

    assert ask(pool, permissions, "redwood-hr-1", RevokingScorer()) == {kept.id}


def test_a_removed_membership_works_at_once(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    shared = document("department", project="redwood-kv-cache")
    add(owner, [shared])
    publish(owner, permissions, [shared])
    assert ask(pool, permissions, "redwood-eng-1", Scorer()) == {shared.id}
    permissions.delete([Tuple("user:redwood-eng-1", "member", "project:redwood-kv-cache")])
    assert ask(pool, permissions, "redwood-eng-1", Scorer()) == set()


def test_nobody_reads_another_tenant(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    ours, theirs = document(), document(tenant="apex")
    add(owner, [ours, theirs])
    publish(owner, permissions, [ours, theirs])
    for user in USERS.values():
        scorer = Scorer()
        other = theirs if user.tenant == "redwood" else ours
        assert other.id not in ask(pool, permissions, user.id, scorer)
        assert not any(other.id in text for text in scorer.seen)
        assert not permissions.readable(user.id, [other.id])
        # Claiming the other tenant gives no principals in it.
        assert permissions.principals(user.id, other.tenant) == set()
    # Even the right principal is useless inside the wrong tenant.
    with acting_as(pool, "apex", principals=["tenant:redwood"]) as connection:
        assert connection.execute("SELECT 1 FROM chunks").fetchall() == []


def test_no_answer_from_openfga_means_no_documents(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    readable = document()
    add(owner, [readable])
    publish(owner, permissions, [readable])
    held = permissions.principals("redwood-hr-1", "redwood")

    class HalfBroken(OpenFGA):
        """Fails after the memberships were read, just before the first live check."""

        def principals(self, user: str, tenant: str) -> set[str]:
            return held

    scorer = Scorer()
    with HalfBroken("http://127.0.0.1:1", "unused", "x") as broken:
        with pytest.raises(PermissionsUnavailable):
            ask(pool, broken, "redwood-hr-1", scorer)
    with OpenFGA("http://127.0.0.1:1", "unused", "x") as down:
        with pytest.raises(PermissionsUnavailable):
            ask(pool, down, "redwood-hr-1", scorer)
    assert scorer.seen == []


# --- The database ---


def test_the_app_role_cannot_escape_row_level_security(
    owner: psycopg.Connection, pool: ConnectionPool
) -> None:
    role = owner.execute(
        "SELECT rolsuper, rolbypassrls, rolcreaterole FROM pg_roles WHERE rolname='secure_rag_app'"
    ).fetchone()
    assert role == (False, False, False)
    tables = owner.execute(
        "SELECT relname, relrowsecurity AND relforcerowsecurity, relowner::regrole::text"
        " FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace"
        " AND relname <> 'alembic_version'"
    ).fetchall()
    assert len(tables) >= 11
    for name, forced, table_owner in tables:
        assert forced, name
        assert table_owner != "secure_rag_app", name


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO document_acl VALUES ('redwood', gen_random_uuid(), 'tenant:redwood')",
        "UPDATE documents SET sensitivity = 'public_internal'",
        "DELETE FROM chunks",
        "UPDATE users SET tenant_id = 'apex'",
        "SELECT * FROM tenants",
        "SELECT * FROM permission_outbox",
        "UPDATE permission_outbox SET status = 'done'",
        "UPDATE messages SET answer = ''",
        "DELETE FROM message_sources",
        "ALTER TABLE chunks DISABLE ROW LEVEL SECURITY",
        "SET ROLE test",  # the owner in the test database
    ],
)
def test_the_app_role_cannot_change_documents_or_permissions(
    pool: ConnectionPool, statement: str
) -> None:
    with pool.connection() as connection:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(statement)
        connection.rollback()


def visible(connection: psycopg.Connection) -> int:
    row = connection.execute(
        "SELECT (SELECT count(*) FROM users) + (SELECT count(*) FROM documents)"
        " + (SELECT count(*) FROM chunks) + (SELECT count(*) FROM document_acl)"
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_a_reused_connection_keeps_no_identity(
    world: None, database: str, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    ours, theirs = document(), document(tenant="apex")
    add(owner, [ours, theirs])
    publish(owner, permissions, [ours, theirs])
    url = psycopg.conninfo.make_conninfo(database, user="secure_rag_app", password="app")
    with ConnectionPool(url, min_size=1, max_size=1) as single:
        with single.connection() as connection:
            backend = connection.info.backend_pid
            assert visible(connection) == 0  # never had an identity
        for failing in (False, True):
            try:
                with acting_as(single, "redwood", "redwood-hr-1", ["tenant:redwood"]) as connection:
                    assert visible(connection) == 4
                    if failing:
                        raise RuntimeError
            except RuntimeError:
                pass
            with single.connection() as connection:
                assert connection.info.backend_pid == backend  # really the same connection
                assert visible(connection) == 0
        with acting_as(single, "apex", principals=["tenant:apex"]) as connection:
            rows = connection.execute("SELECT id FROM documents").fetchall()
            assert [str(row[0]) for row in rows] == [theirs.id]
        # Neither do the extra rights of an admin and an auditor.
        record(single, "redwood", "redwood-hr-1", "sign_in", "allowed")
        for manages, auditor, expected in ((["hr"], True, (1, 1)), ([], False, (0, 0))):
            with acting_as(single, "redwood", manages=manages, auditor=auditor) as connection:
                counts = connection.execute(
                    "SELECT (SELECT count(*) FROM documents), (SELECT count(*) FROM audit_events)"
                ).fetchone()
                assert counts == expected


def test_concurrent_users_never_see_each_others_rows(
    world: None, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    documents = {tenant: document(tenant=tenant) for tenant in TENANTS}
    add(owner, list(documents.values()))
    publish(owner, permissions, list(documents.values()))
    together = threading.Barrier(8)  # twice the size of the pool

    def read(worker: int) -> None:
        tenant = TENANTS[worker % 2]
        together.wait()
        for _ in range(100):
            with acting_as(pool, tenant, principals=[f"tenant:{tenant}"]) as connection:
                rows = connection.execute("SELECT document_id FROM chunks").fetchall()
            assert [str(row[0]) for row in rows] == [documents[tenant].id]

    with ThreadPoolExecutor(8) as threads:
        list(threads.map(read, range(8)))


# --- The model file ---


def test_the_generated_model_matches_its_source() -> None:
    command = "model transform --file /policies/model.fga --input-format fga"
    container = DockerContainer("openfga/cli:v0.9.0").with_command(command)
    with container.with_volume_mapping(str(Path("policies").resolve()), "/policies") as cli:
        assert cli.get_wrapped_container().wait()["StatusCode"] == 0
        generated = json.loads(cli.get_logs()[0])
    assert generated == json.loads(Path("policies/model.json").read_text(encoding="utf-8"))


def test_setup_adds_the_model_only_once(permissions: OpenFGA) -> None:
    before = permissions._call("read", {}, pinned=False), permissions._ids
    permissions.setup(Path("policies/model.json"))
    permissions._call("read", {}, pinned=False)
    assert permissions._ids == before[1]
