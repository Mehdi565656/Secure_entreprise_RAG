from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from secure_rag.api import limits
from secure_rag.api.services import (
    SearchModels,
    User,
    current_user,
    get_llm,
    get_models,
    get_permissions,
    get_pool,
)
from secure_rag.auth import outbox
from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.policy import accepts_grants, grant_tuple
from secure_rag.db.session import acting_as
from secure_rag.generation.llm import LLMSettings, complete
from secure_rag.generation.prompt import ABSTAIN, SYSTEM, build_prompt, cited_numbers
from secure_rag.guards.output import guard
from secure_rag.retrieval.authorized import retrieve
from secure_rag.retrieval.history import owns, recall, remember

NOTICE = "This answer uses only documents available to you and may be incomplete."

router = APIRouter(prefix="/api")
CurrentUser = Annotated[User, Depends(current_user)]
Pool = Annotated[ConnectionPool, Depends(get_pool)]
Permissions = Annotated[OpenFGA, Depends(get_permissions)]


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
    # shortcut: overlapping search passages, store the full text when M6 adds the viewer.
    passages: list[str]


class Grant(BaseModel):
    principal_id: str = Field(pattern=r"^(user|group):[^\s:#*]{1,200}$")


def missing() -> HTTPException:
    """A missing, forbidden or malformed ID gives the same answer (F7)."""
    return HTTPException(404, "Not found")


def managed_document(document_id: str, user: CurrentUser, permissions: Permissions) -> str:
    """A document whose grants this user may change (F8)."""
    try:
        document = str(UUID(document_id))
    except ValueError:
        raise missing() from None
    if not permissions.can_share(user.id, document):
        raise missing()
    return document


ManagedDocument = Annotated[str, Depends(managed_document)]


@router.post("/chat", dependencies=[Depends(limits.questions)])
def chat(
    body: Question,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
    models: Annotated[SearchModels, Depends(get_models)],
    llm: Annotated[LLMSettings, Depends(get_llm)],
) -> Answer:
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
    principals = permissions.principals(user.id, user.tenant)
    with acting_as(pool, user.tenant, principals=principals) as connection:
        document = connection.execute(
            "SELECT title FROM documents WHERE id = %s", (wanted,)
        ).fetchone()
        passages = connection.execute(
            "SELECT content FROM chunks WHERE document_id = %s ORDER BY ordinal", (wanted,)
        ).fetchall()
    # Checked last, on the text that is about to be shown (F9).
    if str(wanted) not in permissions.readable(user.id, [str(wanted)]) or document is None:
        raise missing()
    return Document(id=wanted, title=document[0], passages=[text for (text,) in passages])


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
        raise HTTPException(403, "You cannot grant access to yourself")
    if not permissions.belongs(holder, user.tenant):
        raise HTTPException(422, "Unknown user or group")
    if not accepts_grants(permissions.tuples_of(document)):
        raise HTTPException(409, "Only confidential and restricted documents accept grants")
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
    outbox.change(pool, permissions, user.tenant, document, remove=[held])
