"""Search as one user (plan section 9.3). The only retrieval path the application may use."""

from collections.abc import Callable, Sequence

from psycopg_pool import ConnectionPool

from secure_rag.auth.openfga import OpenFGA
from secure_rag.db.session import acting_as
from secure_rag.retrieval.search import Chunk, hybrid_search, rerank, select


def retrieve(
    pool: ConnectionPool,
    permissions: OpenFGA,
    user: str,
    tenant: str,
    question: str,
    vector: Sequence[float],
    score: Callable[[str, Sequence[str]], Sequence[float]],
    count_tokens: Callable[[str], int],
) -> list[Chunk]:
    """The chunks that may go into the prompt."""
    ranked = search(pool, permissions, user, tenant, question, vector, score)
    return permitted(permissions, user, select(ranked, count_tokens))


def search(
    pool: ConnectionPool,
    permissions: OpenFGA,
    user: str,
    tenant: str,
    question: str,
    vector: Sequence[float],
    score: Callable[[str, Sequence[str]], Sequence[float]],
) -> list[Chunk]:
    """The best chunks for this user, best first.

    Row-level security filters first. It relies on a projection that can be out of date, so
    OpenFGA is asked before the reranker sees any text. `retrieve` asks again before the prompt.
    """
    principals = permissions.principals(user, tenant)
    with acting_as(pool, tenant, principals=principals) as connection:
        candidates = hybrid_search(connection, question, vector)
    return rerank(question, permitted(permissions, user, candidates), score)


def permitted(permissions: OpenFGA, user: str, chunks: Sequence[Chunk]) -> list[Chunk]:
    readable = permissions.readable(user, {str(chunk.document_id) for chunk in chunks})
    return [chunk for chunk in chunks if str(chunk.document_id) in readable]
