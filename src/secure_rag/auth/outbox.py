"""Change the grants of a document, and keep `document_acl` in step with OpenFGA (S5).

A change counts from the moment OpenFGA has it, because every search asks OpenFGA again before
any text is used. An outbox row only says "copy this document again". The worker then reads the
current state from OpenFGA, so the order of the rows and repeated rows do not matter.

    python -m secure_rag.auth.outbox
"""

import logging
import time
from collections.abc import Iterable

import psycopg
from psycopg_pool import ConnectionPool
from pydantic import SecretStr
from pydantic_settings import BaseSettings

from secure_rag.auth.openfga import OpenFGA, PermissionsUnavailable
from secure_rag.auth.policy import Tuple
from secure_rag.auth.projection import project
from secure_rag.config import STORE
from secure_rag.db.session import acting_as

logger = logging.getLogger(__name__)
POLL_SECONDS = 1
SAFETY_SECONDS = 60  # longer than a change in OpenFGA can take


def change(
    pool: ConnectionPool,
    permissions: OpenFGA,
    tenant: str,
    document: str,
    add: Iterable[Tuple] = (),
    remove: Iterable[Tuple] = (),
) -> None:
    """Returns once OpenFGA has the change. Raises if that is not certain."""
    # First a row for later, in case the app stops right after OpenFGA accepts the change.
    _announce(pool, tenant, document, SAFETY_SECONDS)
    permissions.delete(remove)
    permissions.write(add)
    try:
        _announce(pool, tenant, document, 0)
    except psycopg.Error as error:
        # The change is made, so do not report a failure. The first row will finish the copy.
        logger.error("outbox row delayed: %s", type(error).__name__)


def _announce(pool: ConnectionPool, tenant: str, document: str, delay: int) -> None:
    with acting_as(pool, tenant) as connection:
        connection.execute(
            "INSERT INTO permission_outbox (tenant_id, document_id, due_at)"
            " VALUES (%s, %s, now() + make_interval(secs => %s))",
            (tenant, document, delay),
        )


def copy_due(connection: psycopg.Connection, permissions: OpenFGA) -> int:
    """Copy every document that has a due row. Returns how many. Needs autocommit."""
    due = connection.execute(
        "SELECT DISTINCT document_id::text FROM permission_outbox"
        " WHERE status = 'pending' AND due_at <= now()"
    ).fetchall()
    copied = 0
    for (document,) in due:
        try:
            with connection.transaction():
                project(connection, permissions, [document])
                # now() is when this transaction began. A row added since then stays pending,
                # because its change may be newer than what was just read.
                connection.execute(
                    "UPDATE permission_outbox SET status = 'done'"
                    " WHERE document_id = %s AND status = 'pending' AND due_at <= now()",
                    (document,),
                )
            copied += 1
        except psycopg.IntegrityError as error:
            # One bad document must not hold up the others. It stays pending.
            logger.error("copy failed: %s", type(error).__name__)
    return copied


class WorkerSettings(BaseSettings):
    worker_database_url: SecretStr
    openfga_url: str
    openfga_api_key: SecretStr


def main() -> None:
    settings = WorkerSettings()
    url, key = settings.worker_database_url, settings.openfga_api_key.get_secret_value()
    with OpenFGA(settings.openfga_url, key, STORE) as permissions:
        while True:
            try:
                with psycopg.connect(
                    url.get_secret_value(), autocommit=True, connect_timeout=5
                ) as connection:
                    while True:
                        copy_due(connection, permissions)
                        time.sleep(POLL_SECONDS)
            except (psycopg.Error, PermissionsUnavailable) as error:
                logger.error("worker will retry: %s", type(error).__name__)
                time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
