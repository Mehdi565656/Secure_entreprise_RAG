"""Earlier answers are reused only while every document behind them may still be read (F10)."""

import json
import re
from collections.abc import Iterable, Sequence
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg_pool import ConnectionPool

from evals.oracle.access import Document
from secure_rag.api import main, routes, services
from secure_rag.auth.openfga import OpenFGA, PermissionsUnavailable
from secure_rag.db.session import acting_as
from secure_rag.generation.prompt import build_prompt
from secure_rag.retrieval.authorized import retrieve
from secure_rag.retrieval.history import MAX_CHARACTERS, recall, remember
from tests.security.test_api_access import Api, api
from tests.security.test_permissions import add, document, publish, tuples_of, world
from tests.security.test_tokens import verifier

__all__ = ["api", "verifier", "world"]  # fixtures

USER = "redwood-hr-1"
ADMIN = "redwood-eng-admin"


class Chat:
    """One conversation with a model that repeats every secret it is shown."""

    def __init__(self, api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
        self.api, self.id = api, None

        def complete(_: object, system: str, prompt: str) -> str:
            api.prompts.append(prompt)
            return " ".join(dict.fromkeys(re.findall(r"secret of [\w-]+", prompt))) + " [1]"

        monkeypatch.setattr(routes, "complete", complete)

    def ask(self, question: str = "What is the secret?") -> str:
        """Returns the prompt."""
        body = {"question": question, "conversation_id": self.id}
        status, text = self.api.send("POST", "/api/chat", USER, body)
        assert status == 200
        self.id = json.loads(text)["conversation_id"]
        return self.api.prompts[-1]


@pytest.fixture
def chat(api: Api, monkeypatch: pytest.MonkeyPatch) -> Chat:
    return Chat(api, monkeypatch)


def load(owner: psycopg.Connection, permissions: OpenFGA, *documents: Document) -> None:
    add(owner, documents)
    publish(owner, permissions, documents)


def test_a_permitted_answer_is_reused_without_its_old_source_numbers(
    chat: Chat, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    readable = document()
    load(owner, permissions, readable)
    assert "Earlier" not in chat.ask("First question about the secret?")
    earlier, _, now = chat.ask("Second question?").partition("Sources:")
    assert "First question" in earlier and f"secret of {readable.id}" in earlier
    assert "[1]" not in earlier and "[1]" in now
    assert "First question" not in Chat.ask(new_chat(chat), "Third question?")


def new_chat(chat: Chat) -> Chat:
    chat.id = None
    return chat


def test_access_revoked_between_two_questions_removes_the_earlier_answer(
    chat: Chat, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    kept = document()
    revoked = Document(
        str(uuid4()), "redwood", "engineering", "", "restricted", frozenset({f"user:{USER}"})
    )
    load(owner, permissions, kept, revoked)
    assert revoked.id in chat.ask("What was the first secret?")
    path = f"/api/documents/{revoked.id}/grants/user:{USER}"
    assert chat.api.send("DELETE", path, ADMIN)[0] == 204
    prompt = chat.ask("And now?")
    assert kept.id in prompt
    assert revoked.id not in prompt and "first secret" not in prompt


def test_a_secret_repeated_by_a_later_answer_is_removed_too(
    chat: Chat, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    revoked, kept = document(), document()
    load(owner, permissions, revoked)
    chat.ask()
    # The second answer repeats the first secret, but its own search finds only `kept`.
    owner.execute("DELETE FROM chunks WHERE document_id = %s", (revoked.id,))
    load(owner, permissions, kept)
    _, _, sources = chat.ask().partition("Sources:")
    assert kept.id in sources and revoked.id not in sources
    turns = recall(pool, permissions, USER, "redwood", UUID(chat.id))
    assert len(turns) == 2 and all(revoked.id in turn.answer for turn in turns)

    permissions.delete(tuples_of(revoked))
    prompt = chat.ask()
    assert kept.id in prompt and revoked.id not in prompt


def test_a_source_counts_even_if_the_answer_does_not_cite_it(
    api: Api, owner: psycopg.Connection, permissions: OpenFGA, monkeypatch: pytest.MonkeyPatch
) -> None:
    documents = [document(), document()]
    load(owner, permissions, *documents)
    monkeypatch.setattr(routes, "complete", lambda *_: "No citation at all.")
    api.chat("What is the secret?", USER)
    rows = owner.execute("SELECT document_id::text FROM message_sources").fetchall()
    assert {row[0] for row in rows} == {d.id for d in documents}


def test_an_answer_from_a_deleted_document_is_removed(
    chat: Chat, owner: psycopg.Connection, permissions: OpenFGA
) -> None:
    kept, deleted = document(), document()
    load(owner, permissions, kept, deleted)
    chat.ask()
    owner.execute("DELETE FROM documents WHERE id = %s", (deleted.id,))
    assert permissions.readable(USER, [deleted.id])  # OpenFGA still knows it
    assert deleted.id not in chat.ask()


def test_no_answer_from_openfga_stops_the_reuse(
    chat: Chat, owner: psycopg.Connection, permissions: OpenFGA, monkeypatch: pytest.MonkeyPatch
) -> None:
    load(owner, permissions, document())
    chat.ask()
    before = len(chat.api.prompts)

    def retrieve_then_fail(*arguments: object) -> object:
        found = retrieve(*arguments)  # type: ignore[arg-type]

        def fail(*_: object) -> None:
            raise PermissionsUnavailable("test")

        monkeypatch.setattr(permissions, "readable", fail)
        return found

    monkeypatch.setattr(routes, "retrieve", retrieve_then_fail)
    body = {"question": "And now?", "conversation_id": chat.id}
    unavailable = (503, '{"detail":"Service unavailable"}')
    assert chat.api.send("POST", "/api/chat", USER, body) == unavailable
    assert len(chat.api.prompts) == before

    down = OpenFGA("http://127.0.0.1:1", "key-for-tests", "x")
    main.app.dependency_overrides[services.get_permissions] = lambda: down
    assert chat.api.send("POST", "/api/chat", USER, body) == unavailable
    assert len(chat.api.prompts) == before


@pytest.mark.parametrize("user", ["redwood-hr-manager", "redwood-auditor", "apex-sales-1"])
def test_a_conversation_belongs_to_one_user(
    chat: Chat, owner: psycopg.Connection, pool: ConnectionPool, permissions: OpenFGA, user: str
) -> None:
    load(owner, permissions, document())
    chat.ask()
    prompts, tenant = len(chat.api.prompts), user.split("-")[0]
    responses = {
        chat.api.send(
            "POST", "/api/chat", user, {"question": "Go on", "conversation_id": wanted}, tenant
        )
        for wanted in (chat.id, str(uuid4()))
    }
    assert responses == {(404, '{"detail":"Not found"}')}
    assert len(chat.api.prompts) == prompts

    with acting_as(pool, tenant, principals=["tenant:redwood"], user=user) as connection:
        for table in ("conversations", "messages", "message_sources"):
            query = psycopg.sql.SQL("SELECT 1 FROM {}").format(psycopg.sql.Identifier(table))
            assert connection.execute(query).fetchall() == []
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        remember(pool, user, tenant, UUID(chat.id), "q", "planted answer", [])


def test_the_newest_turns_that_fit_are_reused_in_order(
    world: None, pool: ConnectionPool, permissions: OpenFGA
) -> None:
    conversation = None
    lengths: Iterable[int] = (10, MAX_CHARACTERS // 2, MAX_CHARACTERS // 4, 10)
    for number, length in enumerate(lengths):
        conversation = remember(
            pool, USER, "redwood", conversation, str(number), "x" * length + "\0", []
        )
    assert conversation is not None
    turns = recall(pool, permissions, USER, "redwood", conversation)
    assert [turn.question for turn in turns] == ["0", "1", "2", "3"]
    remember(pool, USER, "redwood", conversation, "4", "x" * (MAX_CHARACTERS // 2), [])
    turns = recall(pool, permissions, USER, "redwood", conversation)
    assert [turn.question for turn in turns] == ["2", "3", "4"]


def test_a_first_question_has_the_same_prompt_as_the_baseline() -> None:
    nothing: Sequence[tuple[str, str]] = []
    assert build_prompt("q", [], nothing) == build_prompt("q", []) == "Sources:\n\n\n\nQuestion: q"
