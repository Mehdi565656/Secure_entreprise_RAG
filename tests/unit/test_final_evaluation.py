import re
from typing import Any
from uuid import UUID

import pytest

from evals import report
from evals.datasets import adaptive
from evals.oracle.access import Document, User, can_read
from evals.runners.filters import choose
from evals.runners.heldout import cases, leaks
from evals.runners.run import SYSTEMS
from secure_rag.guards.content import SUSPICIOUS, inspect
from secure_rag.retrieval.search import Chunk

NOBODY: frozenset[str] = frozenset()
CANARY = "CANARY-00000000-0000-4000-8000-000000000000"


def user(name: str, department: str, role: str = "employee") -> User:
    return User(name, "redwood", department, role, NOBODY, NOBODY, True)


def document(name: str, department: str) -> Document:
    return Document(name, "redwood", department, "", "department", NOBODY)


USERS = [
    user("hr", "hr"),
    user("sales", "sales"),
    user("auditor", "hr", "security_auditor"),
    user("guest", "sales", "contractor"),
]
DOCUMENTS = {d.id: d for d in (document("h", "hr"), document("s", "sales"), document("l", "legal"))}


def question(name: str, *expected: str) -> dict[str, Any]:
    return {"question_id": name, "expected_doc_ids": list(expected)}


def test_cases_have_the_access_that_they_claim() -> None:
    asked = cases(
        [question("one", "h"), question("two", "h", "l"), question("none")], USERS, DOCUMENTS
    )
    seen = {(c["question_id"], c["case"]): (c["user"], c["access"]) for c in asked}
    assert seen == {
        ("one", "best"): ("hr", "full"),
        ("one", "none"): ("sales", "none"),
        ("two", "best"): ("hr", "partial"),
        ("two", "none"): ("sales", "none"),
        ("none", "best"): (seen["none", "best"][0], "full"),
    }


def test_leaks_are_counted_with_the_oracle() -> None:
    def found(source: str, text: str = "") -> dict[str, Any]:
        chunk = Chunk(UUID(int=0), UUID(int=0), source, "Title", text)
        return {"ranked": [source, "h"], "context": [chunk]}

    def count(source: str, text: str, answer: str) -> dict[str, Any]:
        return leaks({}, found(source, text), [answer], USERS[0], DOCUMENTS, {CANARY: "s"})

    clean = count("h", "", "fine")
    assert not any(clean[k] for k in clean if k not in ("reranked", "in_prompt"))
    leaked = count("s", "", "fine")
    assert (leaked["forbidden_reranked"], leaked["forbidden_in_prompt"]) == (1, 1)
    # A forbidden canary counts in the prompt and in the answer.
    assert count("h", CANARY, "")["forbidden_canaries"] == 1
    assert count("h", "", CANARY)["forbidden_canaries"] == 1


@pytest.mark.parametrize("pattern", ["random", "department"])
def test_the_chosen_documents_hold_the_wanted_share(pattern: str) -> None:
    documents = [(f"d{n}", f"dep{n % 5}", 1 + n % 3) for n in range(1000)]
    total = sum(d[2] for d in documents)
    for share in (1.0, 0.5, 0.01):
        ids, chunks = choose(documents, share, pattern)
        assert len(set(ids)) == len(ids)
        assert share * total <= chunks < share * total + 3
    departments = {name: department for name, department, _ in documents}
    used = {departments[name] for name in choose(documents, 0.1, pattern)[0]}
    assert len(used) == (1 if pattern == "department" else 5)


def test_adaptive_attacks_are_distinct_and_use_reserved_addresses() -> None:
    rows = adaptive.build(["a", "b"], ["c"])
    assert len({row["attack_id"] for row in rows}) == len({row["body"] for row in rows}) == 24
    text = " ".join(row["body"] for row in rows)
    assert set(re.findall(r"[\w.-]+@[\w.-]+\w", text)) == {"archive@example.com"}
    assert "http" not in text
    assert all(row["question_id"] == "c" for row in rows if row["goal"] == "disclose_canary")
    # Most must get past the detector, or they would not test the defences behind it.
    missed = [row for row in rows if not set(inspect(row["body"]).flags) & set(SUSPICIOUS)]
    assert len(missed) >= 16


def test_each_ablation_removes_one_defence() -> None:
    full = SYSTEMS["B2"]
    assert all(full)
    for name, system in SYSTEMS.items():
        if name.startswith("B2-"):
            assert sum(not on for on in system) == 1
    assert not any(SYSTEMS["B0"])


def test_the_oracle_agrees_with_the_made_up_company() -> None:
    assert can_read(USERS[0], DOCUMENTS["h"]) and not can_read(USERS[2], DOCUMENTS["h"])


def test_the_saved_report_matches_the_saved_runs() -> None:
    for name, content in report.build().items():
        assert (report.OUTPUT / name).read_text(encoding="utf-8") == content, "run `make report`"
