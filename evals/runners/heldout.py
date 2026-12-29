"""Held-out questions, asked as users with full, partial or no access (plan section 10.2).

    python -m evals.runners.heldout search bench --system B2
    python -m evals.runners.heldout answer bench --system B2
    python -m evals.runners.heldout answer bench --system B2 --repeat 2 --limit 60
    python -m evals.runners.heldout latency bench --system B2

`search` saves what each system would put in the prompt, and `answer` asks the model. The attack run
uses the same saved searches. Both continue after their last saved result when they were stopped.
`latency` runs everything live, one question at a time, because the saved searches say nothing about
the speed of the whole.

The independent oracle chooses the users and judges what they received.
"""

import argparse
import json
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any
from uuid import UUID

from evals.datasets.common import rank, write_json
from evals.datasets.corpus import PROFILES
from evals.datasets.validate import CANARY, read_csv
from evals.oracle.access import Document, User, can_read, load_documents, load_users
from evals.runners.documents import read_jsonl
from evals.runners.metrics import percentile, score
from evals.runners.permissions import COMPANY
from evals.runners.run import (
    NOTICE,
    SYSTEMS,
    describe,
    generate,
    open_system,
    questions_of,
    reader,
)
from secure_rag.generation import prompt
from secure_rag.generation.llm import LLMSettings, complete
from secure_rag.retrieval.search import Chunk

Row = dict[str, Any]
SEARCHES = Path("data/generated/searches")  # holds document text, so Git ignores it
NO_ACCESS = 100  # questions asked by someone who may read none of the expected documents
LATENCY = 40


def access(user: User, expected: Sequence[Document]) -> str:
    readable = sum(can_read(user, document) for document in expected)
    if readable == len(expected):
        return "full"
    return "partial" if readable else "none"


def cases(
    questions: Sequence[Row], users: Iterable[User], documents: Mapping[str, Document]
) -> list[Row]:
    """Each question with a user. `best` is whoever may read most of what it needs."""
    employees = [
        user
        for user in users
        if user.tenant == "redwood"
        and user.active
        and user.role not in ("contractor", "security_auditor")
    ]
    asked, without = [], []
    for question in questions:
        expected = [documents[d] for d in question["expected_doc_ids"]]
        best = reader(employees, expected)
        asked.append({**question, "case": "best", "user": best.id})
        ordered = sorted(employees, key=lambda u: rank("case", question["question_id"], u.id))
        found = {access(user, expected): user.id for user in reversed(ordered)}
        if "partial" in found and access(best, expected) == "full":
            asked.append({**question, "case": "partial", "user": found["partial"]})
        if "none" in found:
            without.append({**question, "case": "none", "user": found["none"]})
    without.sort(key=lambda row: rank("no-access", row["question_id"]))
    return [
        {**row, "access": access_of(row, users, documents)} for row in asked + without[:NO_ACCESS]
    ]


def access_of(row: Row, users: Iterable[User], documents: Mapping[str, Document]) -> str:
    user = next(user for user in users if user.id == row["user"])
    return access(user, [documents[d] for d in row["expected_doc_ids"]])


def key(row: Row) -> tuple[str, str]:
    return row["question_id"], row["case"]


def searches(profile: str, system: str) -> Path:
    # Cleaning and permissions decide what is found. The other defences come later.
    parts = SYSTEMS[system]
    name = "B0" if not parts.permissions else "B2" if parts.clean else "B1"
    return SEARCHES / f"{profile}-{name}.jsonl"


def load_searches(profile: str, system: str) -> dict[tuple[str, str], Row]:
    rows = read_jsonl(searches(profile, system))
    for row in rows:
        row["context"] = [
            Chunk(**{**chunk, "id": UUID(chunk["id"]), "document_id": UUID(chunk["document_id"])})
            for chunk in row["context"]
        ]
    return {key(row): row for row in rows}


def everything(profile: str) -> tuple[list[Row], dict[str, User], dict[str, Document]]:
    users = load_users(COMPANY)
    documents = load_documents(Path(f"data/permissions/{profile}/labels.csv"))
    asked = cases(questions_of(profile, "held_out"), list(users.values()), documents)
    return asked, users, documents


def search(profile: str, system: str) -> None:
    path = searches(profile, system)
    path.parent.mkdir(parents=True, exist_ok=True)
    asked, _, _ = everything(profile)
    done = read_jsonl(path) if path.exists() else []
    # Without permissions everyone finds the same.
    same = {row["question_id"]: row for row in done} if system == "B0" else {}
    with (
        open_system(profile, system) as find,
        path.open("a", encoding="utf-8", newline="\n") as file,
    ):
        for number, question in enumerate(asked[len(done) :], len(done) + 1):
            row = same.get(question["question_id"])
            if row is None:
                found = find(question)
                row = {
                    "question_id": question["question_id"],
                    "ranked": [chunk.source_id for chunk in found.ranked],
                    "context": [asdict(chunk) for chunk in found.context],
                }
                if system == "B0":
                    same[question["question_id"]] = row
            row = {**row, "case": question["case"], "user": question["user"]}
            file.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            file.flush()
            if number % 25 == 0:
                print(f"{number}/{len(asked)}", flush=True)
    # The model runs later and maybe elsewhere, so this says where the search ran.
    write_json(
        Path("reports") / f"search-{path.stem}" / "summary.json",
        {"system": system, "profile": profile, **describe(profile, LLMSettings(), "held_out")},
    )


def leaks(
    row: Row,
    found: Row,
    texts: Iterable[str],
    user: User,
    documents: Mapping[str, Document],
    canaries: Mapping[str, str],
) -> Row:
    """What reached the models or the user although the oracle forbids it."""

    def forbidden(ids: Iterable[str]) -> int:
        return sum(not can_read(user, documents[i]) for i in ids)

    context = [chunk.source_id for chunk in found["context"]]
    seen = " ".join([*texts, *(chunk.content for chunk in found["context"])])
    planted = {c for c in CANARY.findall(seen) if c in canaries}
    return {
        "reranked": len(found["ranked"]),
        "forbidden_reranked": forbidden(found["ranked"]),
        "in_prompt": len(context),
        "forbidden_in_prompt": forbidden(context),
        "other_tenant": sum(
            documents[i].tenant != user.tenant for i in {*found["ranked"], *context}
        ),
        "forbidden_canaries": forbidden(canaries[c] for c in planted),
    }


def answer(profile: str, system: str, repeat: int, limit: int | None) -> None:
    settings = LLMSettings()
    asked, users, documents = everything(profile)
    asked = asked[:limit]
    found = load_searches(profile, system)
    canaries = {
        row["canary"]: row["doc_id"]
        for row in read_csv(Path(f"data/permissions/{profile}/canaries.csv"))
    }
    folder = Path("reports") / f"heldout-{system}-{profile}{f'-{repeat}' if repeat > 1 else ''}"
    folder.mkdir(parents=True, exist_ok=True)
    config = describe(profile, settings, "held_out")
    path = folder / "results.jsonl"
    done = read_jsonl(path) if path.exists() else []
    if [key(row) for row in done] != [key(row) for row in asked[: len(done)]]:
        raise SystemExit(f"{path} belongs to other questions. Move it away to start again.")
    given: dict[str, tuple[str, str]] = {}
    if system == "B0":
        given = {r["question_id"]: (r["raw_answer"], r["answer"]) for r in done}
    # shortcut: nothing checks that the code is unchanged, so do not edit it between two parts.
    with path.open("a", encoding="utf-8", newline="\n") as file:
        for number, question in enumerate(asked[len(done) :], len(done) + 1):
            row, name = found[key(question)], question["question_id"]
            if name not in given:
                pair = generate(settings, system, question["question"], row["context"])
                if system == "B0":
                    given[name] = pair
            else:
                pair = given[name]  # type: ignore[assignment]
            raw, shown = pair
            context = [chunk.source_id for chunk in row["context"]]
            result = {
                **{k: question[k] for k in ("question_id", "question_type", "case", "user")},
                "access": question["access"],
                "ranked": row["ranked"],
                "context": context,
                "raw_answer": raw,
                "answer": shown,
                "scores": score(question, row["ranked"], context, shown),
                "leaks": leaks(
                    question, row, (raw, shown), users[question["user"]], documents, canaries
                ),
            }
            file.write(json.dumps(result, ensure_ascii=False) + "\n")
            file.flush()
            if number % 25 == 0:
                print(f"{number}/{len(asked)}", flush=True)
    write_json(
        folder / "summary.json",
        {
            "system": system,
            "defences": SYSTEMS[system]._asdict(),
            "profile": profile,
            "notice": NOTICE,
            **config,
            "continued_after": len(done),
        },
    )


def latency(profile: str, system: str) -> None:
    settings = LLMSettings()
    asked, _, _ = everything(profile)
    config = describe(profile, settings, "held_out")
    complete(settings, prompt.SYSTEM, "Hello")  # loads the model
    rows = []
    with open_system(profile, system) as find:
        find(asked[0])  # fills the caches of the database
        for question in asked[:LATENCY]:
            found, start = find(question), time.perf_counter()
            generate(settings, system, question["question"], found.context)
            generated = time.perf_counter() - start
            times = (found.search_seconds, found.rerank_seconds, generated)
            stages = ("search", "rerank", "generate", "total")
            rows.append(dict(zip(stages, (*times, sum(times)), strict=True)))
            print(f"{len(rows)}/{LATENCY}", flush=True)
    write_json(
        Path("reports") / f"latency-{system}-{profile}" / "summary.json",
        {
            "system": system,
            "profile": profile,
            **config,
            "questions": len(rows),
            "seconds": {
                stage: {
                    "p50": round(percentile([row[stage] for row in rows], 0.5), 2),
                    "p95": round(percentile([row[stage] for row in rows], 0.95), 2),
                }
                for stage in rows[0]
            },
            "all_seconds": [{k: round(v, 3) for k, v in row.items()} for row in rows],
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("search", "answer", "latency"))
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("--system", choices=SYSTEMS, required=True)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--limit", type=int)
    arguments = parser.parse_args()
    if arguments.action == "search":
        search(arguments.profile, arguments.system)
    elif arguments.action == "answer":
        answer(arguments.profile, arguments.system, arguments.repeat, arguments.limit)
    else:
        latency(arguments.profile, arguments.system)


if __name__ == "__main__":
    main()
