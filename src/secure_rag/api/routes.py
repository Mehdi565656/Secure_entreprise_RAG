from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from secure_rag.api.services import (
    SearchModels,
    User,
    current_user,
    get_llm,
    get_models,
    get_permissions,
    get_pool,
)
from secure_rag.auth.openfga import OpenFGA
from secure_rag.db.session import acting_as
from secure_rag.generation.llm import LLMSettings, complete
from secure_rag.generation.prompt import ABSTAIN, SYSTEM, build_prompt, cited_numbers
from secure_rag.retrieval.authorized import retrieve

NOTICE = "This answer uses only documents available to you and may be incomplete."

router = APIRouter(prefix="/api")
CurrentUser = Annotated[User, Depends(current_user)]
Pool = Annotated[ConnectionPool, Depends(get_pool)]
Permissions = Annotated[OpenFGA, Depends(get_permissions)]


class Question(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class Citation(BaseModel):
    number: int
    document_id: UUID
    title: str


class Answer(BaseModel):
    answer: str
    citations: list[Citation]
    notice: str = NOTICE  # on every answer, or it would reveal that hidden documents exist


class Document(BaseModel):
    id: UUID
    title: str
    # shortcut: overlapping search passages, store the full text when M6 adds the viewer.
    passages: list[str]


@router.post("/chat")
def chat(
    body: Question,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
    models: Annotated[SearchModels, Depends(get_models)],
    llm: Annotated[LLMSettings, Depends(get_llm)],
) -> Answer:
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
    if not context:
        return Answer(answer=ABSTAIN, citations=[])
    answer = complete(llm, SYSTEM, build_prompt(body.question, context))
    return Answer(
        answer=answer,
        citations=[
            Citation(number=n, document_id=context[n - 1].document_id, title=context[n - 1].title)
            for n in cited_numbers(answer)
            if 1 <= n <= len(context)
        ],
    )


@router.get("/documents/{document_id}")
def open_document(
    document_id: str, user: CurrentUser, pool: Pool, permissions: Permissions
) -> Document:
    """A missing, forbidden or malformed ID gives the same answer (F7)."""
    missing = HTTPException(404, "Not found")
    try:
        wanted = UUID(document_id)
    except ValueError:
        raise missing from None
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
        raise missing
    return Document(id=wanted, title=document[0], passages=[text for (text,) in passages])
