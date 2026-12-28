"""Copy permissions from OpenFGA to `document_acl` for fast filtering (S5)."""

from collections.abc import Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor

import psycopg

from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.policy import Tuple, document_principals

LOCK = 4_071_283  # any number that nothing else uses


def publish(
    connection: psycopg.Connection,
    permissions: OpenFGA,
    documents: Mapping[str, Sequence[Tuple]],
) -> None:
    """Give each document exactly these tuples. `documents` maps a document ID to them."""
    current = _read(permissions, documents)
    # Old access ends before new access starts, so a failure in between can only hide.
    permissions.delete(t for d, tuples in documents.items() for t in set(current[d]) - set(tuples))
    permissions.write(t for d, tuples in documents.items() for t in set(tuples) - set(current[d]))
    project(connection, permissions, documents)


def project(
    connection: psycopg.Connection, permissions: OpenFGA, documents: Collection[str]
) -> None:
    """Replace the `document_acl` rows of these documents with what OpenFGA says now."""
    with connection.transaction(), connection.cursor() as cursor:
        # One copy at a time. Otherwise a slow one could overwrite a newer one with older data.
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
        current = _read(permissions, documents)
        cursor.execute(
            "DELETE FROM document_acl WHERE document_id = ANY(%s::uuid[])", (list(documents),)
        )
        cursor.executemany(
            "INSERT INTO document_acl (tenant_id, document_id, principal_id) VALUES (%s, %s, %s)",
            [
                (tenant.user.removeprefix("tenant:"), document, principal)
                for document, tuples in current.items()
                for tenant in tuples
                if tenant.relation == "tenant"
                for principal in sorted(document_principals(tuples))
            ],
        )


def _read(permissions: OpenFGA, documents: Collection[str]) -> dict[str, list[Tuple]]:
    with ThreadPoolExecutor(8) as threads:
        return dict(zip(documents, threads.map(permissions.tuples_of, documents), strict=True))
