import time
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from secure_rag.api import limits
from secure_rag.api.services import (
    LLM,
    SearchModels,
    User,
    current_user,
    get_models,
    get_permissions,
    get_pool,
)
from secure_rag.audit import log
from secure_rag.audit.log import record
from secure_rag.auth import outbox
from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.policy import accepts_grants, grant_tuple
from secure_rag.db.session import acting_as
from secure_rag.generation.llm import complete
from secure_rag.generation.prompt import ABSTAIN, SYSTEM, build_prompt, cited_numbers
from secure_rag.guards.content import SUSPICIOUS
from secure_rag.guards.output import guard
from secure_rag.ingestion.chunking import join
from secure_rag.retrieval.authorized import retrieve
from secure_rag.retrieval.history import owns, recall, remember

NOTICE = "This answer uses only documents available to you and may be incomplete."

router = APIRouter(prefix="/api")
CurrentUser = Annotated[User, Depends(current_user)]
Pool = Annotated[ConnectionPool, Depends(get_pool)]
Permissions = Annotated[OpenFGA, Depends(get_permissions)]
Models = Annotated[SearchModels, Depends(get_models)]
HOLDER = r"^(user|group):[^\s:#*]{1,200}$"
EVENTS_PER_PAGE = 100


class Question(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    conversation_id: UUID | None = None  # none starts a new conversation


class Citation(BaseModel):
    number: int
    document_id: UUID
    title: str


class Answer(BaseModel):
    conversation_id: UUID
    answer: str
    citations: list[Citation]
    notice: str = NOTICE  # on every answer, or it would reveal that hidden documents exist


class Document(BaseModel):
    id: UUID
    title: str
    text: str
    suspicious: bool  # it contains instructions for an AI, or hidden text


class Grant(BaseModel):
    principal_id: str = Field(pattern=HOLDER)


def missing() -> HTTPException:
    """A missing, forbidden or malformed ID gives the same answer (F7)."""
    return HTTPException(404, "Not found")


def managed_document(
    document_id: str, user: CurrentUser, pool: Pool, permissions: Permissions
) -> str:
    """A document whose grants this user may change (F8)."""
    try:
        document = str(UUID(document_id))
    except ValueError:
        raise missing() from None
    if not permissions.can_share(user.id, document):
        record(pool, user.tenant, user.id, "manage", "denied", [document])
        raise missing()
    return document


ManagedDocument = Annotated[str, Depends(managed_document)]


@router.post("/chat", dependencies=[Depends(limits.questions)])
def chat(
    body: Question,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
    models: Models,
    llm: LLM,
) -> Answer:
    started = time.perf_counter()
    if body.conversation_id and not owns(pool, user.id, user.tenant, body.conversation_id):
        raise missing()
    # shortcut: searches with the new question only, add the earlier one if follow-ups find little.
    context = retrieve(
        pool,
        permissions,
        user.id,
        user.tenant,
        body.question,
        models.embedder.query(body.question),
        models.reranker.scores,
        models.count_tokens,
    )
    answer = ABSTAIN
    sources = {str(chunk.document_id) for chunk in context}
    decision: log.Decision = "failed"
    try:
        if context:
            earlier = (
                recall(pool, permissions, user.id, user.tenant, body.conversation_id)
                if body.conversation_id
                else []
            )
            # This answer can repeat an earlier one, so it also depends on the documents behind it.
            sources = sources.union(*(turn.sources for turn in earlier))
            turns = [(turn.question, turn.answer) for turn in earlier]
            # Nothing is shown or saved before the whole answer has been checked (S19).
            answer = guard(
                complete(llm, SYSTEM, build_prompt(body.question, context, turns)), len(context)
            )
        decision = "no_answer" if answer == ABSTAIN else "answered"
    finally:
        # Also when the model fails, because it may have received the documents.
        record(
            pool,
            user.tenant,
            user.id,
            "chat",
            decision,
            sources,
            started=started,
            question=body.question,
        )
    conversation = remember(
        pool, user.id, user.tenant, body.conversation_id, body.question, answer, sources
    )
    return Answer(
        conversation_id=conversation,
        answer=answer,
        citations=[
            Citation(number=n, document_id=context[n - 1].document_id, title=context[n - 1].title)
            for n in cited_numbers(answer)  # the guard removed invented ones
        ],
    )


@router.get("/documents/{document_id}")
def open_document(
    document_id: str, user: CurrentUser, pool: Pool, permissions: Permissions
) -> Document:
    try:
        wanted = UUID(document_id)
    except ValueError:
        raise missing() from None
    started = time.perf_counter()
    principals = permissions.principals(user.id, user.tenant)
    with acting_as(pool, user.tenant, principals=principals) as connection:
        document = connection.execute(
            "SELECT title, flags && %s::text[] FROM documents WHERE id = %s",
            (list(SUSPICIOUS), wanted),
        ).fetchone()
        passages = connection.execute(
            "SELECT content FROM chunks WHERE document_id = %s ORDER BY ordinal", (wanted,)
        ).fetchall()
    # Checked last, on the text that is about to be shown (F9).
    readable = document is not None and str(wanted) in permissions.readable(user.id, [str(wanted)])
    record(
        pool,
        user.tenant,
        user.id,
        "open_document",
        "allowed" if readable else "denied",
        [str(wanted)],
        started=started,
    )
    if not readable or document is None:
        raise missing()
    return Document(
        id=wanted,
        title=document[0],
        text=join([text for (text,) in passages]),
        suspicious=document[1],
    )


CHANGES = [Depends(limits.changes)]


@router.post("/documents/{document_id}/grants", status_code=204, dependencies=CHANGES)
def grant(
    body: Grant,
    document: ManagedDocument,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
) -> None:
    holder = body.principal_id
    # Otherwise managing a document would amount to reading it.
    if holder in permissions.principals(user.id, user.tenant):
        record(pool, user.tenant, user.id, "grant", "denied", [document], holder)
        raise HTTPException(403, "You cannot grant access to yourself")
    if not permissions.belongs(holder, user.tenant):
        raise HTTPException(422, "Unknown user or group")
    if not accepts_grants(permissions.tuples_of(document)):
        raise HTTPException(409, "Only confidential and restricted documents accept grants")
    record(pool, user.tenant, user.id, "grant", "allowed", [document], holder)
    outbox.change(pool, permissions, user.tenant, document, add=[grant_tuple(document, holder)])


@router.delete(
    "/documents/{document_id}/grants/{principal_id}", status_code=204, dependencies=CHANGES
)
def revoke(
    principal_id: str,
    document: ManagedDocument,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
) -> None:
    """Works from the next request on. Access through another grant or a role remains."""
    held = grant_tuple(document, principal_id)
    if held not in permissions.tuples_of(document):
        raise missing()
    record(pool, user.tenant, user.id, "revoke", "allowed", [document], principal_id)
    outbox.change(pool, permissions, user.tenant, document, remove=[held])


def audit_events(
    user: CurrentUser, pool: Pool, permissions: Permissions, before: UUID | None = None
) -> list[log.Event]:
    """Decisions in the auditor's own tenant (F11). `before` is the last ID of the page above."""
    if not permissions.is_auditor(user.id, user.tenant):
        record(pool, user.tenant, user.id, "audit", "denied")
        raise HTTPException(403, "Only security auditors can open the audit log")
    return log.read(pool, user.tenant, before, EVENTS_PER_PAGE)


AuditEvents = Annotated[list[log.Event], Depends(audit_events)]


@router.get("/audit")
def audit(events: AuditEvents) -> list[log.Event]:
    return events
