"""Queue uploads and deletions for the ingestion worker (S8)."""

from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Form, HTTPException, UploadFile
from psycopg.rows import class_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from secure_rag.api.limits import changes
from secure_rag.api.routes import CurrentUser, Permissions, Pool, missing
from secure_rag.api.services import User
from secure_rag.audit.log import record
from secure_rag.db.session import acting_as
from secure_rag.ingestion.parse import KINDS, MAX_FILE
from secure_rag.ingestion.worker import may_upload

router = APIRouter(prefix="/api", dependencies=[Depends(changes)])
MAX_WAITING = 20  # files per user, so that one user cannot fill the database


class Upload(BaseModel):
    id: UUID
    status: Literal["waiting", "done", "quarantined", "failed"]
    reason: str
    flags: list[str]
    document_id: UUID | None


@router.post("/documents", status_code=202)
def upload(
    file: UploadFile,
    department: Annotated[str, Form(max_length=100)],
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
    sensitivity: Annotated[
        Literal["public_internal", "department", "confidential", "restricted"], Form()
    ] = "department",
    project: Annotated[str | None, Form(max_length=100)] = None,
) -> Upload:
    name = (file.filename or "").replace("\\", "/").rpartition("/")[2]
    stem, _, kind = name.rpartition(".")
    if not stem.strip() or kind.lower() not in KINDS or len(name) > 200 or not name.isprintable():
        raise HTTPException(422, f"The file name must end in one of: {', '.join(KINDS)}")
    held = permissions.principals(user.id, user.tenant)
    if not may_upload(held, user.tenant, department, project or None):
        record(pool, user.tenant, user.id, "upload", "denied")
        raise HTTPException(403, "You cannot upload to this department or project")
    content = file.file.read(MAX_FILE + 1)
    if len(content) > MAX_FILE:
        raise HTTPException(413, "Too large")
    job = uuid4()
    record(pool, user.tenant, user.id, "upload", "allowed", target=f"upload:{job}")
    _queue(
        pool,
        user,
        id=job,
        action="upload",
        file_name=name,
        department=department,
        project=project or None,
        sensitivity=sensitivity,
        content=content,
    )
    return _find(pool, user, job)


@router.get("/uploads/{upload_id}")
def upload_status(upload_id: UUID, user: CurrentUser, pool: Pool) -> Upload:
    return _find(pool, user, upload_id)


@router.delete("/documents/{document_id}", status_code=204)
def delete_document(
    document_id: str, user: CurrentUser, pool: Pool, permissions: Permissions
) -> None:
    try:
        document = str(UUID(document_id))
    except ValueError:
        raise missing() from None
    if not permissions.can_delete(user.id, document):
        record(pool, user.tenant, user.id, "delete", "denied", [document])
        raise missing()
    record(pool, user.tenant, user.id, "delete", "allowed", [document])
    # Queued first, so that the text also goes away if the app stops right after this.
    _queue(pool, user, id=uuid4(), action="delete", document_id=document)
    # From here on nobody can read it.
    permissions.delete(permissions.tuples_of(document))


def _queue(pool: ConnectionPool, user: User, **values: object) -> None:
    with acting_as(pool, user.tenant, user=user.id) as connection:
        waiting = connection.execute(
            "SELECT count(*) FROM ingestion_jobs WHERE status = 'waiting'"
        ).fetchone()
        if waiting and waiting[0] >= MAX_WAITING:
            raise HTTPException(429, "Too many files are waiting", {"Retry-After": "60"})
        job = {
            "document_id": None,
            "file_name": "",
            "department": "",
            "project": None,
            "sensitivity": "",
            "content": b"",
            **values,
        }
        connection.execute(
            "INSERT INTO ingestion_jobs (id, tenant_id, user_id, action, document_id, file_name,"
            " department, project, sensitivity, content) VALUES (%(id)s, %(tenant)s, %(user)s,"
            " %(action)s, %(document_id)s, %(file_name)s, %(department)s, %(project)s,"
            " %(sensitivity)s, %(content)s)",
            {**job, "tenant": user.tenant, "user": user.id},
        )


def _find(pool: ConnectionPool, user: User, job: UUID) -> Upload:
    with (
        acting_as(pool, user.tenant, user=user.id) as connection,
        connection.cursor(row_factory=class_row(Upload)) as cursor,
    ):
        found = cursor.execute(
            "SELECT id, status, reason, flags, document_id FROM ingestion_jobs"
            " WHERE id = %s AND action = 'upload'",
            (job,),
        ).fetchone()
    if found is None:
        raise missing()
    return found
