"""Loading and searching against a real PostgreSQL, with stand-ins for the large models."""

from collections.abc import Iterator, Sequence
from dataclasses import replace

import psycopg
import pytest
from testcontainers.community.postgres import PostgresContainer
from tokenizers import Tokenizer, models, pre_tokenizers

from secure_rag.db.migrate import migrate
from secure_rag.ingestion.store import Document, ingest, remove_missing
from secure_rag.retrieval.search import hybrid_search

IMAGE = "pgvector/pgvector:1.0.0-pg18-trixie"
_SPEC = Tokenizer(models.WordLevel({"[UNK]": 0}, unk_token="[UNK]"))
_SPEC.pre_tokenizer = pre_tokenizers.WhitespaceSplit()
TOKENIZER = _SPEC.compile()
DOCUMENT = Document(
    tenant_id="redwood",
    source_id="doc-1",
    source_type="confluence",
    title="Rollback runbook",
    owner_department="engineering",
    project=None,
    sensitivity="department",
    trust_level="official",
    content="Restart the scheduler before the rollback.",
)


def embed(texts: Sequence[str]) -> list[list[float]]:
    return [[1.0 if "lunch" in text.lower() else 0.0, 1.0] + [0.0] * 382 for text in texts]


@pytest.fixture(scope="module")
def database() -> Iterator[str]:
    with PostgresContainer(IMAGE, driver=None) as container:
        url = container.get_connection_url()
        migrate(url)
        migrate(url)  # a second run must do nothing
        yield url


@pytest.fixture
def connection(database: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(database, autocommit=True) as open_connection:
        open_connection.execute("TRUNCATE tenants CASCADE")
        open_connection.execute("INSERT INTO tenants VALUES ('redwood', 'A'), ('apex', 'B')")
        yield open_connection


def load(connection: psycopg.Connection, *documents: Document) -> int:
    return ingest(connection, documents, TOKENIZER, embed)


def chunk_texts(connection: psycopg.Connection) -> list[str]:
    return [row[0] for row in connection.execute("SELECT content FROM chunks ORDER BY ordinal")]


def test_loading_twice_changes_nothing(connection: psycopg.Connection) -> None:
    assert load(connection, DOCUMENT) == 1
    before = connection.execute("SELECT id, document_id FROM chunks").fetchall()
    assert load(connection, DOCUMENT) == 0
    assert connection.execute("SELECT id, document_id FROM chunks").fetchall() == before


def test_a_changed_document_replaces_its_old_text(connection: psycopg.Connection) -> None:
    load(connection, replace(DOCUMENT, content="old words " * 500))
    assert len(chunk_texts(connection)) > 1
    load(connection, replace(DOCUMENT, content="New text."))
    assert chunk_texts(connection) == ["New text."]
    assert connection.execute("SELECT version FROM documents").fetchone() == (2,)


def test_a_changed_label_is_stored(connection: psycopg.Connection) -> None:
    load(connection, DOCUMENT)
    assert load(connection, replace(DOCUMENT, sensitivity="restricted")) == 1
    assert connection.execute("SELECT sensitivity FROM documents").fetchone() == ("restricted",)


def test_a_deleted_document_and_its_text_disappear(connection: psycopg.Connection) -> None:
    other = replace(DOCUMENT, tenant_id="apex")
    load(connection, DOCUMENT, other)
    assert remove_missing(connection, "redwood", []) == 1
    remaining = connection.execute("SELECT DISTINCT tenant_id FROM chunks").fetchall()
    assert remaining == [("apex",)]


def test_a_failed_document_leaves_nothing_behind(connection: psycopg.Connection) -> None:
    with pytest.raises(psycopg.errors.DataException):
        ingest(connection, [DOCUMENT], TOKENIZER, lambda texts: [[1.0]] * len(texts))
    assert connection.execute("SELECT count(*) FROM documents").fetchone() == (0,)


def test_a_chunk_cannot_belong_to_another_tenants_document(connection: psycopg.Connection) -> None:
    load(connection, DOCUMENT)
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        connection.execute("UPDATE chunks SET tenant_id = 'apex'")


def test_empty_and_unusual_text_can_be_loaded(connection: psycopg.Connection) -> None:
    empty = replace(DOCUMENT, content="")
    null = replace(DOCUMENT, source_id="doc-2", content="a\0b")
    assert load(connection, empty, null) == 2
    assert sorted(chunk_texts(connection)) == ["Rollback runbook", "ab"]


def test_search_combines_meaning_and_words(connection: psycopg.Connection) -> None:
    lunch = replace(DOCUMENT, source_id="doc-2", title="Lunch", content="Pizza on Friday.")
    load(connection, DOCUMENT, lunch)
    # The vector points at the lunch document. Only the words point at the runbook.
    by_vector = hybrid_search(connection, "zebra", embed(["lunch"])[0])
    assert by_vector[0].source_id == "doc-2"
    by_words = hybrid_search(connection, "How do I restart the scheduler?", embed(["x"])[0])
    assert by_words[0].source_id == "doc-1"


def test_search_treats_query_syntax_as_plain_words(connection: psycopg.Connection) -> None:
    load(connection, DOCUMENT)
    for question in ("a & | ! :* 'b", "'; DROP TABLE chunks; --", "the of", ""):
        hybrid_search(connection, question, embed(["x"])[0])
    assert chunk_texts(connection)
