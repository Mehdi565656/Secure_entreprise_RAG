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
MAX_PER_DOCUMENT = 3
CONTEXT_TOKENS = 3200
RRF_K = 60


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
# shortcut: exact search reads every chunk, add an HNSW index when section 10.5 compares them.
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


def fuse(rankings: Sequence[Sequence[Chunk]]) -> list[Chunk]:
    """Reciprocal rank fusion: a chunk scores 1 / (60 + position) in each list it appears in."""
    scores: Counter[UUID] = Counter()
    chunks = {}
    for ranking in rankings:
        for position, chunk in enumerate(ranking, 1):
            scores[chunk.id] += 1 / (RRF_K + position)  # type: ignore[assignment]
            chunks[chunk.id] = chunk
    return sorted(chunks.values(), key=lambda chunk: (-scores[chunk.id], chunk.id))


def hybrid_search(
    connection: psycopg.Connection, question: str, vector: Sequence[float]
) -> list[Chunk]:
    with connection.cursor(row_factory=class_row(Chunk)) as cursor:
        by_vector = cursor.execute(VECTOR_SEARCH, (str(list(vector)), CANDIDATES)).fetchall()
        by_text = cursor.execute(TEXT_SEARCH, (question, CANDIDATES)).fetchall()
    return fuse([by_vector, by_text])


def rerank(
    question: str,
    chunks: Sequence[Chunk],
    score: Callable[[str, Sequence[str]], Sequence[float]],
) -> list[Chunk]:
    top = chunks[:RERANKED]
    scores = score(question, [f"{chunk.title}\n{chunk.content}" for chunk in top])
    ranked = sorted(zip(scores, top, strict=True), key=lambda pair: -pair[0])
    return [chunk for _, chunk in ranked]


def select(chunks: Sequence[Chunk], count_tokens: Callable[[str], int]) -> list[Chunk]:
    """Keep the best chunks that fit, with a limit for each document."""
    chosen: list[Chunk] = []
    per_document: Counter[UUID] = Counter()
    used = 0
    for chunk in chunks:
        size = count_tokens(chunk.content)
        if per_document[chunk.document_id] == MAX_PER_DOCUMENT or used + size > CONTEXT_TOKENS:
            continue
        chosen.append(chunk)
        per_document[chunk.document_id] += 1
        used += size
        if len(chosen) == MAX_CHUNKS:
            break
    return chosen
