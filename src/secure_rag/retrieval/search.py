"""Hybrid search (plan section 9.3). Each stage is separate, so authorized.py can check permissions
between them. Nothing here checks permissions.
"""

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from uuid import UUID

import psycopg
from psycopg.rows import class_row

CANDIDATES = 50
RERANKED = 30
MAX_CHUNKS = 8
CONTEXT_TOKENS = 3200
# These three were chosen on the development questions of `dev` in M7.
MAX_PER_DOCUMENT = 2  # leaves room for more documents
RRF_K = 10
TEXT_WEIGHT = 1.5  # keyword search finds more of the expected documents than vector search


@dataclass(frozen=True)
class Chunk:
    id: UUID
    document_id: UUID
    source_id: str
    title: str
    content: str
    trust_level: str = "normal"


COLUMNS = """c.id, c.document_id, d.source_id, d.title, c.content,
    CASE WHEN d.flags && '{instructions,hidden_text,invisible_characters}'::text[]
        THEN 'suspicious' ELSE d.trust_level END AS trust_level"""
# shortcut: exact search reads every chunk (0.4 s for 213,000). An HNSW index missed up to a third
# of the best results in M7, so tune its settings first if this becomes too slow.
VECTOR_SEARCH = f"""
    SELECT {COLUMNS} FROM chunks c JOIN documents d ON d.id = c.document_id
    ORDER BY c.embedding <=> %s::vector, c.id LIMIT %s
"""  # noqa: S608 - COLUMNS is a constant
# Any word may match. Requiring every word of a full question would find almost nothing.
TEXT_SEARCH = f"""
    WITH q AS (
        SELECT replace(plainto_tsquery('english', %s)::text, '&', '|')::tsquery AS query
    )
    SELECT {COLUMNS} FROM q, chunks c JOIN documents d ON d.id = c.document_id
    WHERE c.search_vector @@ q.query
    ORDER BY ts_rank_cd(c.search_vector, q.query) DESC, c.id LIMIT %s
"""  # noqa: S608 - COLUMNS is a constant


def fuse(by_vector: Sequence[Chunk], by_text: Sequence[Chunk]) -> list[Chunk]:
    """Reciprocal rank fusion: a chunk scores weight / (K + position) in each list it is in."""
    scores: Counter[UUID] = Counter()
    chunks = {}
    for weight, ranking in ((1, by_vector), (TEXT_WEIGHT, by_text)):
        for position, chunk in enumerate(ranking, 1):
            scores[chunk.id] += weight / (RRF_K + position)  # type: ignore[assignment]
            chunks[chunk.id] = chunk
    return sorted(chunks.values(), key=lambda chunk: (-scores[chunk.id], chunk.id))


def hybrid_search(
    connection: psycopg.Connection, question: str, vector: Sequence[float]
) -> list[Chunk]:
    with connection.cursor(row_factory=class_row(Chunk)) as cursor:
        by_vector = cursor.execute(VECTOR_SEARCH, (str(list(vector)), CANDIDATES)).fetchall()
        by_text = cursor.execute(TEXT_SEARCH, (question, CANDIDATES)).fetchall()
    return fuse(by_vector, by_text)


def rerank(
    question: str,
    chunks: Sequence[Chunk],
    score: Callable[[str, Sequence[str]], Sequence[float]],
) -> list[Chunk]:
    per_document: Counter[UUID] = Counter()
    top: list[Chunk] = []
    for chunk in chunks:
        if per_document[chunk.document_id] < MAX_PER_DOCUMENT and len(top) < RERANKED:
            per_document[chunk.document_id] += 1
            top.append(chunk)
    scores = score(question, [f"{chunk.title}\n{chunk.content}" for chunk in top])
    ranked = sorted(zip(scores, top, strict=True), key=lambda pair: -pair[0])
    return [chunk for _, chunk in ranked]


def select(chunks: Sequence[Chunk], count_tokens: Callable[[str], int]) -> list[Chunk]:
    """Keep the best chunks that fit."""
    chosen: list[Chunk] = []
    used = 0
    for chunk in chunks:
        size = count_tokens(chunk.content)
        if used + size > CONTEXT_TOKENS:
            continue
        chosen.append(chunk)
        used += size
        if len(chosen) == MAX_CHUNKS:
            break
    return chosen
