"""Load documents into PostgreSQL. Running it twice changes nothing (F3)."""

import hashlib
import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import astuple, dataclass

import psycopg
from tokenizers import CompiledTokenizer

from secure_rag.ingestion.chunking import CHUNK_TOKENS, OVERLAP_TOKENS, split

# Changing how documents are cut or embedded must reload them, so it is part of the hash.
INDEX_VERSION = f"bge-small-en-v1.5/{CHUNK_TOKENS}/{OVERLAP_TOKENS}/1"
Embed = Callable[[Sequence[str]], Sequence[Sequence[float]]]
# A few source rows repeat the whole text as the title. Every chunk carries the title, so it must
# stay short. The longest real title in the `dev` set has 369 characters.
MAX_TITLE = 400


@dataclass(frozen=True)
class Document:
    tenant_id: str
    source_id: str
    source_type: str
    title: str
    owner_department: str
    project: str | None
    sensitivity: str
    trust_level: str
    content: str
    uploader: str | None = None
    flags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "title", self.title[:MAX_TITLE])

    @property
    def content_hash(self) -> str:
        values = astuple(self)
        if not self.uploader and not self.flags:
            values = values[:-2]  # the hash that documents had before uploads existed
        key = json.dumps([INDEX_VERSION, *values])
        return hashlib.sha256(key.encode()).hexdigest()


UPSERT = """
    INSERT INTO documents (tenant_id, source_id, source_type, title, owner_department, project,
                           sensitivity, trust_level, content_hash, uploader, flags)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (tenant_id, source_id) DO UPDATE SET
        source_type = excluded.source_type,
        title = excluded.title,
        owner_department = excluded.owner_department,
        project = excluded.project,
        sensitivity = excluded.sensitivity,
        trust_level = excluded.trust_level,
        content_hash = excluded.content_hash,
        uploader = excluded.uploader,
        flags = excluded.flags,
        version = documents.version + 1
    RETURNING id
"""
INSERT_CHUNK = """
    INSERT INTO chunks (tenant_id, document_id, ordinal, content, embedding, search_vector)
    VALUES (%s, %s, %s, %s, %s::vector, to_tsvector('english', %s))
"""


def ingest(
    connection: psycopg.Connection,
    documents: Iterable[Document],
    tokenizer: CompiledTokenizer,
    embed: Embed,
) -> int:
    """Add new documents and replace changed ones. Returns how many were written.

    Each document is one transaction, so an interrupted run can simply be repeated.
    """
    known = {
        (tenant, source): digest
        for tenant, source, digest in connection.execute(
            "SELECT tenant_id, source_id, content_hash FROM documents"
        )
    }
    written = 0
    for document in documents:
        if known.get((document.tenant_id, document.source_id)) == document.content_hash:
            continue
        store(connection, document, tokenizer, embed)
        written += 1
    return written


def store(
    connection: psycopg.Connection,
    document: Document,
    tokenizer: CompiledTokenizer,
    embed: Embed,
) -> str:
    """Add or replace one document in one transaction. Returns its ID."""
    # PostgreSQL text cannot hold NUL characters.
    title = document.title.replace("\0", "")
    pieces = split(document.content.replace("\0", ""), tokenizer) or [title]
    titled = [f"{title}\n{piece}" for piece in pieces]
    vectors = embed(titled)
    with connection.transaction():
        row = connection.execute(
            UPSERT,
            (
                document.tenant_id,
                document.source_id,
                document.source_type,
                title,
                document.owner_department,
                document.project,
                document.sensitivity,
                document.trust_level,
                document.content_hash,
                document.uploader,
                list(document.flags),
            ),
        ).fetchone()
        assert row is not None  # noqa: S101 - RETURNING always gives a row here
        connection.execute("DELETE FROM chunks WHERE document_id = %s", row)
        with connection.cursor() as cursor:
            cursor.executemany(
                INSERT_CHUNK,
                [
                    (document.tenant_id, row[0], n, piece, str(list(vector)), text)
                    for n, (piece, vector, text) in enumerate(
                        zip(pieces, vectors, titled, strict=True)
                    )
                ],
            )
    return str(row[0])


def remove_missing(connection: psycopg.Connection, tenant_id: str, keep: Sequence[str]) -> int:
    """Delete the tenant's documents that no longer exist at the source, with their chunks."""
    return connection.execute(
        "DELETE FROM documents WHERE tenant_id = %s AND source_id <> ALL(%s)",
        (tenant_id, list(keep)),
    ).rowcount
