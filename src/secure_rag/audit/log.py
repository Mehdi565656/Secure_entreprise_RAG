"""Who did what, when, and what was decided (S21, F11). IDs only: never a question, title or text.

Every entry is written before its result is shown or its change is made. If it cannot be written,
the request fails. So nothing happens without a record, but a recorded change may have failed.
"""

import hashlib
import hmac
import time
from collections.abc import Iterable
from datetime import datetime
from typing import Literal
from uuid import UUID

from psycopg.rows import class_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from secure_rag.config import get_settings
from secure_rag.db.session import acting_as

# The database accepts only these values too.
EventType = Literal[
    "sign_in", "chat", "open_document", "manage", "grant", "revoke", "upload", "delete", "audit"
]
Decision = Literal["allowed", "denied", "answered", "no_answer", "failed"]


class Event(BaseModel):
    id: UUID
    created_at: datetime
    user_id: str
    event_type: str
    decision: str
    document_ids: list[UUID]
    target: str | None  # who a grant is for, or which upload
    latency_ms: int | None
    query_hash: str | None


def fingerprint(question: str) -> str:
    """Shows that two questions were the same. Without the key nobody can test a guess."""
    key = get_settings().audit_key.get_secret_value().encode()
    return hmac.new(key, question.strip().encode(), hashlib.sha256).hexdigest()


def record(
    pool: ConnectionPool,
    tenant: str,
    user: str,
    event: EventType,
    decision: Decision,
    documents: Iterable[str] = (),
    target: str | None = None,
    started: float | None = None,
    question: str | None = None,
) -> None:
    """`started` is a time.perf_counter() value."""
    latency = None if started is None else round((time.perf_counter() - started) * 1000)
    with acting_as(pool, tenant, user=user) as connection:
        connection.execute(
            "INSERT INTO audit_events (tenant_id, user_id, event_type, decision, document_ids,"
            " target, latency_ms, query_hash) VALUES (%s, %s, %s, %s, %s::uuid[], %s, %s, %s)",
            (
                tenant,
                user,
                event,
                decision,
                sorted(set(documents)),
                target,
                latency,
                None if question is None else fingerprint(question),
            ),
        )


def read(pool: ConnectionPool, tenant: str, before: UUID | None, limit: int) -> list[Event]:
    """Newest first. The caller must have checked that the user is an auditor of this tenant."""
    with (
        acting_as(pool, tenant, auditor=True) as connection,
        connection.cursor(row_factory=class_row(Event)) as cursor,
    ):
        return cursor.execute(
            "SELECT id, created_at, user_id, event_type, decision, document_ids, target,"
            " latency_ms, query_hash FROM audit_events"
            " WHERE %(before)s::uuid IS NULL OR id < %(before)s ORDER BY id DESC LIMIT %(limit)s",
            {"before": before, "limit": limit},
        ).fetchall()
