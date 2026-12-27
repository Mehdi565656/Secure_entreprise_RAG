"""Choose which questions and documents go into each profile (plan section 3.2)."""

import heapq
import math
import re
from array import array
from collections import defaultdict
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

from evals.datasets.common import rank

Row = dict[str, Any]


@dataclass(frozen=True)
class Profile:
    documents: int
    questions: int | None  # None: all of them
    hard_negatives: int  # per question
    second_tenant: int


PROFILES = {
    # tiny uses development questions only, so that tests never touch the held-out set.
    "tiny": Profile(documents=500, questions=60, hard_negatives=3, second_tenant=100),
    "dev": Profile(documents=10_000, questions=None, hard_negatives=10, second_tenant=1_000),
    "bench": Profile(documents=50_000, questions=None, hard_negatives=20, second_tenant=1_000),
}

HEAD = 1_500  # characters of each document compared with the questions
COMMON = 0.01  # terms in more documents than this say nothing about similarity
_WORD = re.compile(r"[a-z0-9]{3,}")


def quotas(sizes: Mapping[str, int], total: int) -> dict[str, int]:
    """Share `total` in proportion to `sizes`, by largest remainder. Never more than a size."""
    available = sum(sizes.values())
    if total > available:
        raise ValueError(f"{total} requested, {available} available")
    if total == 0:
        return dict.fromkeys(sizes, 0)
    exact = {key: total * size / available for key, size in sizes.items()}
    result = {key: math.floor(value) for key, value in exact.items()}
    by_remainder = sorted(exact, key=lambda key: (result[key] - exact[key], key))
    for key in by_remainder[: total - sum(result.values())]:
        result[key] += 1
    return result


def split_questions(questions: Sequence[Row]) -> list[Row]:
    """Add a `split`: half of each question type for development, half held out."""
    by_type: dict[str, list[Row]] = defaultdict(list)
    for question in sorted(questions, key=lambda q: rank("split", q["question_id"])):
        by_type[question["question_type"]].append(question)
    rows = [
        {**question, "split": "development" if index % 2 == 0 else "held_out"}
        for group in by_type.values()
        for index, question in enumerate(group)
    ]
    return sorted(rows, key=lambda q: q["question_id"])


def choose_questions(questions: Sequence[Row], count: int | None) -> list[Row]:
    if count is None:
        return list(questions)
    pool: dict[str, list[Row]] = defaultdict(list)
    for question in questions:
        if question["split"] == "development":
            pool[question["question_type"]].append(question)
    share = quotas({key: len(rows) for key, rows in pool.items()}, count)
    chosen = [
        question
        for key, rows in pool.items()
        for question in sorted(rows, key=lambda q: rank("question", q["question_id"]))[: share[key]]
    ]
    return sorted(chosen, key=lambda q: q["question_id"])


def _batches(path: Path, columns: list[str]) -> Iterator[Any]:
    yield from pq.ParquetFile(path).iter_batches(4_000, columns=columns)


def hard_negatives(path: Path, questions: Sequence[Row], per_question: int) -> list[str]:
    """Documents that share the most rare words with each question, without its gold documents."""
    words = [sorted(set(_WORD.findall(q["question"].lower()))) for q in questions]
    # For every word in a question: the positions of the documents that contain it.
    postings = {word: array("I") for terms in words for word in terms}
    ids: list[str] = []
    for batch in _batches(path, ["doc_id", "title", "content"]):
        heads = pc.utf8_slice_codeunits(batch.column(2), 0, HEAD).to_pylist()
        rows = zip(batch.column(0).to_pylist(), batch.column(1).to_pylist(), heads, strict=True)
        for doc_id, title, head in rows:
            for word in postings.keys() & set(_WORD.findall(f"{title} {head}".lower())):
                postings[word].append(len(ids))
            ids.append(doc_id)

    best: list[list[tuple[float, str]]] = []
    for question, terms in zip(questions, words, strict=True):
        scores: dict[int, float] = defaultdict(float)
        for word in terms:
            if 0 < len(postings[word]) <= max(1, COMMON * len(ids)):
                weight = math.log(len(ids) / len(postings[word]))
                for position in postings[word]:
                    scores[position] += weight
        gold = set(question["expected_doc_ids"])
        entries = ((round(s, 6), ids[n]) for n, s in scores.items() if ids[n] not in gold)
        best.append(heapq.nlargest(per_question, entries))

    # Every question's closest document first, then every second closest, and so on.
    order = [
        entries[position][1]
        for position in range(per_question)
        for entries in best
        if position < len(entries)
    ]
    return list(dict.fromkeys(order))


def choose_documents(path: Path, questions: Sequence[Row], profile: Profile) -> dict[str, str]:
    """Map each chosen document ID to why it was chosen."""
    gold = {doc_id for q in questions for doc_id in q["expected_doc_ids"]}
    source_types: dict[str, str] = {}
    for batch in _batches(path, ["doc_id", "source_type"]):
        for doc_id, source_type in zip(
            batch.column(0).to_pylist(), batch.column(1).to_pylist(), strict=True
        ):
            source_types.setdefault(doc_id, source_type)
    if missing := gold - source_types.keys():
        raise ValueError(f"{len(missing)} gold documents are not in the dataset")
    if len(gold) > profile.documents:
        raise ValueError(f"{len(gold)} gold documents do not fit in {profile.documents}")

    chosen = dict.fromkeys(gold, "gold")
    room = (profile.documents - len(gold)) * 2 // 3  # keep a third of the rest for the sample
    for doc_id in hard_negatives(path, questions, profile.hard_negatives):
        if room and doc_id not in chosen:
            chosen[doc_id] = "hard_negative"
            room -= 1

    remaining: dict[str, list[str]] = defaultdict(list)
    for doc_id, source_type in source_types.items():
        if doc_id not in chosen:
            remaining[source_type].append(doc_id)
    share = quotas(
        {key: len(rows) for key, rows in remaining.items()}, profile.documents - len(chosen)
    )
    for source_type, doc_ids in remaining.items():
        ranked = heapq.nsmallest(share[source_type], doc_ids, key=lambda d: rank("sample", d))
        chosen.update(dict.fromkeys(ranked, "sample"))
    return chosen


def read_documents(path: Path, doc_ids: Collection[str]) -> list[Row]:
    """The dataset gives four IDs to two different documents each. The first one wins."""
    wanted = pa.array(sorted(doc_ids))
    rows: dict[str, Row] = {}
    for batch in _batches(path, ["doc_id", "source_type", "title", "content"]):
        for row in batch.filter(pc.is_in(batch.column(0), value_set=wanted)).to_pylist():
            rows.setdefault(row["doc_id"], row)
    return list(rows.values())


def second_tenant(path: Path, count: int) -> list[Row]:
    """OrgForge's real documents. Its simulator event records are left out."""
    columns = ["doc_id", "doc_type", "title", "body", "dept", "is_external", "category"]
    rows = [
        {
            "doc_id": row["doc_id"],
            "source_type": row["doc_type"],
            "title": row["title"],
            "content": row["body"],
            "department_hint": row["dept"],
            "external": row["is_external"],
        }
        for row in pq.read_table(path, columns=columns).to_pylist()
        if row["category"] == "artifact"
    ]
    groups: dict[str, list[Row]] = defaultdict(list)
    for row in rows:
        groups[row["source_type"]].append(row)
    share = quotas({key: len(group) for key, group in groups.items()}, min(count, len(rows)))
    return [
        row
        for key, group in groups.items()
        for row in sorted(group, key=lambda r: rank("tenant-b", r["doc_id"]))[: share[key]]
    ]
