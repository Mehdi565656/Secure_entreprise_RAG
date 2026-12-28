"""Write new permissions to OpenFGA, then copy them to `document_acl` for fast filtering (S5)."""

from collections.abc import Mapping, Sequence

import psycopg

from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.policy import Tuple, document_principals


def publish(
    connection: psycopg.Connection,
    permissions: OpenFGA,
    tenant: str,
    documents: Mapping[str, Sequence[Tuple]],
) -> None:
    """`documents` maps a document ID to its tuples. Needs a connection that owns the tables.

    shortcut: only adds to OpenFGA, M4 removes old tuples through the outbox.
    """
    permissions.write(t for tuples in documents.values() for t in tuples)
    with connection.transaction(), connection.cursor() as cursor:
        cursor.execute(
            "DELETE FROM document_acl WHERE document_id = ANY(%s::uuid[])", (list(documents),)
        )
        cursor.executemany(
            "INSERT INTO document_acl (tenant_id, document_id, principal_id) VALUES (%s, %s, %s)",
            [
                (tenant, document, principal)
                for document, tuples in documents.items()
                for principal in sorted(document_principals(tuples))
            ],
        )
