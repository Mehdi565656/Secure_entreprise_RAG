"""Carry out uploads and deletions. The API only puts them in a queue.

This service may write documents. The API may not, so taking over the API is not enough to change
what other people read.

    python -m secure_rag.ingestion.worker
"""

import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple
from uuid import UUID

import httpx2
import psycopg
from psycopg.rows import class_row
from pydantic import SecretStr
from pydantic_settings import BaseSettings
from tokenizers import CompiledTokenizer

from secure_rag.auth.openfga import OpenFGA, PermissionsUnavailable
from secure_rag.auth.policy import document_tuples
from secure_rag.auth.projection import publish
from secure_rag.config import STORE
from secure_rag.guards.content import SECRET, has_instructions, strip_invisible
from secure_rag.ingestion.parse import Rejected
from secure_rag.ingestion.sandbox import Parsed, Parser
from secure_rag.ingestion.store import Document, Embed, store
from secure_rag.retrieval.models import Embedder, load_tokenizer

logger = logging.getLogger(__name__)
POLL_SECONDS = 1


class Job(NamedTuple):
    id: UUID
    tenant_id: str
    user_id: str
    action: str
    document_id: UUID | None
    file_name: str
    department: str
    project: str | None
    sensitivity: str
    content: bytes


class Tools(NamedTuple):
    permissions: OpenFGA
    parse: Callable[[str, bytes], Parsed]
    tokenizer: CompiledTokenizer
    embed: Embed


def may_upload(principals: set[str], tenant: str, department: str, project: str | None) -> bool:
    """Only into a department and project that the user belongs to (S8)."""
    return f"department:{tenant}/{department}" in principals and (
        project is None or f"project:{project}" in principals
    )


def run_next(connection: psycopg.Connection, tools: Tools) -> bool:
    """Finish the oldest job. Returns False if there was none. Needs autocommit.

    A job stays in the queue until its last step, and every step can be repeated.
    """
    columns = psycopg.sql.SQL(", ").join(map(psycopg.sql.Identifier, Job._fields))
    query = psycopg.sql.SQL(
        "SELECT {} FROM ingestion_jobs WHERE status = 'waiting' ORDER BY created_at, id LIMIT 1"
    ).format(columns)
    with connection.cursor(row_factory=class_row(Job)) as cursor:
        job = cursor.execute(query).fetchone()
    if job is None:
        return False
    document, status, reason = job.document_id, "done", ""
    flags: list[str] = []
    try:
        if job.action == "delete":
            _delete(connection, tools, job)
        else:
            document, flags = _upload(connection, tools, job)
    except _Quarantined:
        status, reason = "quarantined", "The file contains a password, key or token"
    except Rejected as error:
        status, reason = "failed", str(error)
    # The file itself is not kept.
    connection.execute(
        "UPDATE ingestion_jobs SET status = %s, reason = %s, flags = %s, document_id = %s,"
        " content = '' WHERE id = %s",
        (status, reason, flags, document, job.id),
    )
    return True


class _Quarantined(Exception):
    pass


def _delete(connection: psycopg.Connection, tools: Tools, job: Job) -> None:
    tools.permissions.delete(tools.permissions.tuples_of(str(job.document_id)))
    connection.execute("DELETE FROM documents WHERE id = %s", (job.document_id,))


def _upload(connection: psycopg.Connection, tools: Tools, job: Job) -> tuple[UUID, list[str]]:
    # Asked again, because the job may have waited while the user changed departments.
    held = tools.permissions.principals(job.user_id, job.tenant_id)
    if not may_upload(held, job.tenant_id, job.department, job.project):
        raise Rejected("You cannot upload to this department or project")
    title, _, kind = job.file_name.rpartition(".")
    parsed = tools.parse(kind.lower(), job.content)
    if parsed.has_secret or SECRET.search(title):
        raise _Quarantined
    flags = {*parsed.flags}
    if has_instructions(title):
        flags.add("instructions")
    document = Document(
        tenant_id=job.tenant_id,
        # Includes the uploader, so nobody can replace, or find out about, another's file.
        source_id=f"upload/{job.user_id}/{job.department}/{job.file_name}",
        source_type="upload",
        title=strip_invisible(title),
        owner_department=job.department,
        project=job.project,
        sensitivity=job.sensitivity,
        trust_level="normal",  # an uploader cannot declare a file official
        content=parsed.text,
        uploader=job.user_id,
        flags=tuple(sorted(flags)),
    )
    row = connection.execute(
        "SELECT id::text FROM documents WHERE tenant_id = %s AND source_id = %s",
        (document.tenant_id, document.source_id),
    ).fetchone()
    if row:
        # The new text may be more sensitive. End open access before anyone can read it, and
        # keep the grants that an admin gave.
        current = tools.permissions.tuples_of(row[0])
        tools.permissions.delete(t for t in current if t.relation.startswith("open_to_"))
        grants = [t.user.removesuffix("#member") for t in current if t.relation == "granted"]
    else:
        grants = [f"user:{job.user_id}"]  # otherwise a restricted file has no reader at all
    stored = store(connection, document, tools.tokenizer, tools.embed)
    tuples = document_tuples(
        stored,
        job.tenant_id,
        job.department,
        job.project,
        job.sensitivity,
        grants,
        uploader=job.user_id,
    )
    publish(connection, tools.permissions, {stored: tuples})
    return UUID(stored), sorted(flags)


class WorkerSettings(BaseSettings):
    ingest_database_url: SecretStr
    openfga_url: str
    openfga_api_key: SecretStr
    models_dir: Path
    parser_socket: str


def main() -> None:
    settings = WorkerSettings()
    url, folder = settings.ingest_database_url, settings.models_dir / "bge-small-en-v1.5"
    key = settings.openfga_api_key.get_secret_value()
    with OpenFGA(settings.openfga_url, key, STORE) as permissions:
        tools = Tools(
            permissions,
            Parser(settings.parser_socket),
            load_tokenizer(folder),
            Embedder(folder).documents,
        )
        while True:
            try:
                with psycopg.connect(
                    url.get_secret_value(), autocommit=True, connect_timeout=5
                ) as connection:
                    while True:
                        if not run_next(connection, tools):
                            time.sleep(POLL_SECONDS)
            except (psycopg.Error, PermissionsUnavailable, httpx2.HTTPError) as error:
                logger.error("worker will retry: %s", type(error).__name__)
                time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
