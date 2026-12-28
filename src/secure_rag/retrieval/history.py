"""Conversations. Each belongs to one user, and an earlier answer is checked before reuse (F10)."""

from collections.abc import Iterable
from typing import NamedTuple
from uuid import UUID

from psycopg_pool import ConnectionPool

from secure_rag.auth.openfga import OpenFGA
from secure_rag.db.session import acting_as

MAX_TURNS = 10
# About 1,000 tokens of English. Ollama drops the start of a prompt that does not fit.
MAX_CHARACTERS = 4000


class Turn(NamedTuple):
    question: str
    answer: str
    sources: frozenset[str]


def owns(pool: ConnectionPool, user: str, tenant: str, conversation: UUID) -> bool:
    with acting_as(pool, tenant, user=user) as connection:
        row = connection.execute("SELECT 1 FROM conversations WHERE id = %s", (conversation,))
        return row.fetchone() is not None


def recall(
    pool: ConnectionPool, permissions: OpenFGA, user: str, tenant: str, conversation: UUID
) -> list[Turn]:
    """The newest turns that may go into a prompt, oldest first.

    A turn is dropped whole if the user may no longer read even one document behind it.
    """
    principals = permissions.principals(user, tenant)
    with acting_as(pool, tenant, principals=principals, user=user) as connection:
        rows = connection.execute(
            "SELECT question, answer, array(SELECT document_id::text FROM message_sources"
            " WHERE message_id = messages.id) FROM messages WHERE conversation_id = %s"
            " ORDER BY created_at DESC, id DESC LIMIT %s",
            (conversation, MAX_TURNS),
        ).fetchall()
        turns = [Turn(question, answer, frozenset(ids)) for question, answer, ids in rows]
        sources = sorted({source for turn in turns for source in turn.sources})
        # A deleted document is gone here, even if OpenFGA still knows it.
        listed = connection.execute(
            "SELECT id::text FROM documents WHERE id = ANY(%s::uuid[])", (sources,)
        ).fetchall()
    readable = permissions.readable(user, (source for (source,) in listed))
    kept: list[Turn] = []
    room = MAX_CHARACTERS
    for turn in turns:
        if not turn.sources <= readable:
            continue
        room -= len(turn.question) + len(turn.answer)
        if room < 0:
            break
        kept.append(turn)
    return kept[::-1]


def remember(
    pool: ConnectionPool,
    user: str,
    tenant: str,
    conversation: UUID | None,
    question: str,
    answer: str,
    sources: Iterable[str],
) -> UUID:
    """Save one turn and return its conversation, which is new if none is given.

    `sources` must hold every document that could have influenced the answer, cited or not,
    including those behind the earlier turns that were in its prompt.
    """
    with acting_as(pool, tenant, user=user) as connection:
        if conversation is None:
            row = connection.execute(
                "INSERT INTO conversations (tenant_id, user_id) VALUES (%s, %s) RETURNING id",
                (tenant, user),
            ).fetchone()
            assert row is not None  # noqa: S101 - RETURNING always gives a row here
            conversation = row[0]
        # PostgreSQL text cannot hold NUL characters.
        row = connection.execute(
            "INSERT INTO messages (tenant_id, conversation_id, question, answer)"
            " VALUES (%s, %s, %s, %s) RETURNING id",
            (tenant, conversation, question.replace("\0", ""), answer.replace("\0", "")),
        ).fetchone()
        assert row is not None  # noqa: S101
        connection.cursor().executemany(
            "INSERT INTO message_sources (tenant_id, message_id, document_id) VALUES (%s, %s, %s)",
            [(tenant, row[0], source) for source in sorted(set(sources))],
        )
    return conversation
