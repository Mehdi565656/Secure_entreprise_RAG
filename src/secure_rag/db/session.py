"""Database access as one user, under row-level security."""

from collections.abc import Iterable, Iterator
from contextlib import contextmanager

import psycopg
from psycopg_pool import ConnectionPool

from secure_rag.auth.tokens import Claims


@contextmanager
def acting_as(
    pool: ConnectionPool,
    tenant: str,
    subject: str = "",
    principals: Iterable[str] = (),
    user: str = "",
    manages: Iterable[str] = (),
    auditor: bool = False,
) -> Iterator[psycopg.Connection]:
    """One transaction that sees only what these principals may see, and this user's conversations.

    `manages` adds the titles of these departments' documents, and `auditor` the audit log. Ask
    OpenFGA before setting either.

    The third argument of set_config makes each value end with the transaction, so the next user of
    the pooled connection starts with nothing (S4).
    """
    with pool.connection() as connection, connection.transaction():
        connection.execute(
            "SELECT set_config('app.tenant', %s, true), set_config('app.subject', %s, true),"
            " set_config('app.principals', %s::text[]::text, true),"
            " set_config('app.user', %s, true), set_config('app.manages', %s::text[]::text, true),"
            " set_config('app.auditor', %s, true)",
            (
                tenant,
                subject,
                sorted(principals),
                user,
                sorted(manages),
                "true" if auditor else "",
            ),
        )
        yield connection


def find_user(pool: ConnectionPool, claims: Claims) -> str | None:
    """The active user behind a token, or None."""
    with acting_as(pool, claims.tenant, claims.subject) as connection:
        row = connection.execute("SELECT id FROM users WHERE status = 'active'").fetchone()
    return row[0] if row else None
