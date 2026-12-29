"""The pages. They call the same functions as the API, so every check exists once."""

from pathlib import Path
from typing import Annotated, Any, NamedTuple
from uuid import UUID

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape

from secure_rag.api import limits, routes
from secure_rag.api.routes import CurrentUser, ManagedDocument, Models, Permissions, Pool
from secure_rag.api.services import LLM
from secure_rag.auth.policy import accepts_grants
from secure_rag.auth.sessions import Session, browser_session
from secure_rag.db.session import acting_as
from secure_rag.guards.output import to_html

LISTED = 50

router = APIRouter()
# Escapes every value in the .html templates.
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
BrowserSession = Annotated[Session | None, Depends(browser_session)]


class Visitor(NamedTuple):
    id: str
    csrf: str
    auditor: bool
    manages: list[str]  # departments


def visitor(user: CurrentUser, session: BrowserSession, permissions: Permissions) -> Visitor:
    return Visitor(
        user.id,
        session.csrf if session else "",
        permissions.is_auditor(user.id, user.tenant),
        permissions.manages(user.id, user.tenant),
    )


CurrentVisitor = Annotated[Visitor, Depends(visitor)]


def page(request: Request, name: str, status: int = 200, **values: Any) -> HTMLResponse:
    return templates.TemplateResponse(request, name, values, status)


def error_page(request: Request, status: int, message: str) -> Response:
    """The same page for every reason behind one status, so it reveals nothing (F7)."""
    partial = "HX-Request" in request.headers
    if status == 401:  # Keycloak often signs the user in again without a question
        if partial:
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", 303)
    if partial:
        return HTMLResponse(escape(message), status)
    return page(request, "error.html", status, message=message)


@router.get("/")
def home(request: Request, session: BrowserSession) -> Response:
    if session:
        return RedirectResponse("/chat", 303)
    return page(request, "welcome.html")


@router.get("/chat")
def chat_page(request: Request, visitor: CurrentVisitor) -> Response:
    if visitor.auditor:  # can read no document, so has nothing to ask
        return RedirectResponse("/audit", 303)
    return page(request, "chat.html", visitor=visitor, conversation="")


@router.post("/chat", dependencies=[Depends(limits.questions)])
def ask(
    request: Request,
    question: Annotated[str, Form(min_length=1, max_length=2000)],
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
    models: Models,
    llm: LLM,
    conversation_id: Annotated[UUID | None, Form()] = None,
) -> Response:
    body = routes.Question(question=question, conversation_id=conversation_id)
    answer = routes.chat(body, user, pool, permissions, models, llm)
    links = {c.number: f"/documents/{c.document_id}" for c in answer.citations}
    return page(
        request,
        "turn.html",
        question=question,
        answer=answer,
        text=Markup(to_html(answer.answer, links)),  # noqa: S704 - to_html escapes everything
        links=links,
        conversation=answer.conversation_id,
    )


@router.get("/documents/{document_id}")
def document_page(
    request: Request,
    document_id: str,
    visitor: CurrentVisitor,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
) -> Response:
    document = routes.open_document(document_id, user, pool, permissions)
    return page(request, "document.html", visitor=visitor, document=document)


@router.get("/manage")
def manage_page(
    request: Request,
    visitor: CurrentVisitor,
    user: CurrentUser,
    pool: Pool,
    q: Annotated[str, Query(max_length=200)] = "",
) -> Response:
    """Titles and labels of the admin's departments. Not the text, which needs a grant."""
    if not visitor.manages:
        raise routes.missing()
    with acting_as(pool, user.tenant, manages=visitor.manages) as connection:
        documents = connection.execute(
            "SELECT id, title, owner_department, sensitivity FROM documents"
            " WHERE strpos(lower(title), lower(%s)) > 0"
            # Those that accept grants first.
            " ORDER BY sensitivity NOT IN ('confidential', 'restricted'), title, id LIMIT %s",
            (q.replace("\0", ""), LISTED),
        ).fetchall()
    return page(request, "manage.html", visitor=visitor, documents=documents, q=q, limit=LISTED)


@router.get("/manage/{document_id}")
def grants_page(
    request: Request,
    document: ManagedDocument,
    visitor: CurrentVisitor,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
) -> Response:
    with acting_as(pool, user.tenant, manages=visitor.manages) as connection:
        row = connection.execute(
            "SELECT title, owner_department, sensitivity FROM documents WHERE id = %s", (document,)
        ).fetchone()
    if row is None:
        raise routes.missing()
    values = _grants(document, user, permissions)
    return page(request, "grants.html", visitor=visitor, row=row, **values)


@router.post("/manage/{document_id}/grants", dependencies=routes.CHANGES)
def add_grant(
    request: Request,
    holder: Annotated[str, Form(pattern=routes.HOLDER)],
    document: ManagedDocument,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
) -> Response:
    routes.grant(routes.Grant(principal_id=holder), document, user, pool, permissions)
    return page(request, "grant_list.html", partial=True, **_grants(document, user, permissions))


@router.delete("/manage/{document_id}/grants/{principal_id}", dependencies=routes.CHANGES)
def remove_grant(
    request: Request,
    principal_id: str,
    document: ManagedDocument,
    user: CurrentUser,
    pool: Pool,
    permissions: Permissions,
) -> Response:
    routes.revoke(principal_id, document, user, pool, permissions)
    return page(request, "grant_list.html", partial=True, **_grants(document, user, permissions))


def _grants(document: str, user: CurrentUser, permissions: Permissions) -> dict[str, Any]:
    tuples = permissions.tuples_of(document)
    granted = sorted(t.user.removesuffix("#member") for t in tuples if t.relation == "granted")
    # An admin cannot grant access to themselves.
    taken = {*granted, *permissions.principals(user.id, user.tenant)}
    return {
        "document": document,
        "granted": granted,
        "open": accepts_grants(tuples),
        "holders": [h for h in permissions.holders(user.tenant) if h not in taken],
    }


@router.get("/audit")
def audit_page(request: Request, visitor: CurrentVisitor, events: routes.AuditEvents) -> Response:
    return page(request, "audit.html", visitor=visitor, events=events, limit=routes.EVENTS_PER_PAGE)
