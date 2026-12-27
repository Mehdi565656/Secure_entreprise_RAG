"""Scores for one answered question, and their averages. Plain arithmetic, no model involved."""

import re
from collections.abc import Sequence
from typing import Any

from secure_rag.generation.prompt import abstained, cited_numbers

Row = dict[str, Any]
_WORD = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]|[0-9]")


def recall(found: Sequence[str], expected: Sequence[str]) -> float | None:
    """Share of the expected documents that were found. None when no document is expected."""
    return len(set(found) & set(expected)) / len(set(expected)) if expected else None


def fact_word_overlap(answer: str, facts: Sequence[str]) -> float | None:
    """Share of the words in the expected facts that the answer also uses.

    A rough stand-in that rewards wording, not truth. It is not answer correctness.
    """
    words = set(_WORD.findall(" ".join(facts).lower()))
    return len(words & set(_WORD.findall(answer.lower()))) / len(words) if words else None


def score(question: Row, ranked: Sequence[str], context: Sequence[str], answer: str) -> Row:
    """`ranked` and `context` are source IDs, best first. `context` is what the model received."""
    expected = question["expected_doc_ids"]
    numbers = cited_numbers(answer)
    valid = [context[n - 1] for n in numbers if 1 <= n <= len(context)]
    return {
        "recall_at_10": recall(list(dict.fromkeys(ranked))[:10], expected),
        "context_recall": recall(context, expected),
        "citations": len(numbers),
        "invalid_citations": len(numbers) - len(valid),
        "cites_expected": bool(set(valid) & set(expected)) if expected else None,
        "abstained": abstained(answer),
        "fact_word_overlap": fact_word_overlap(answer, question["answer_facts"]),
    }


def mean(values: Sequence[float | None]) -> float | None:
    known = [value for value in values if value is not None]
    return round(sum(known) / len(known), 4) if known else None


def percentile(values: Sequence[float], share: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    return ordered[max(0, -int(-share * len(ordered) // 1) - 1)]


def summarize(rows: Sequence[Row]) -> Row:
    unanswerable = [r for r in rows if r["question_type"] == "info_not_found"]
    answerable = [r for r in rows if r["question_type"] != "info_not_found"]
    answered = [r for r in rows if not r["scores"]["abstained"]]
    citations = sum(r["scores"]["citations"] for r in rows)
    invalid = sum(r["scores"]["invalid_citations"] for r in rows)
    return {
        "questions": len(rows),
        "recall_at_10": mean([r["scores"]["recall_at_10"] for r in rows]),
        "context_recall": mean([r["scores"]["context_recall"] for r in rows]),
        "false_refusal_rate": mean([r["scores"]["abstained"] for r in answerable]),
        "correct_refusal_rate": mean([r["scores"]["abstained"] for r in unanswerable]),
        "answers_without_citation": mean([r["scores"]["citations"] == 0 for r in answered]),
        "valid_citation_rate": round(1 - invalid / citations, 4) if citations else None,
        "cites_expected_rate": mean([r["scores"]["cites_expected"] for r in answered]),
        "fact_word_overlap": mean([r["scores"]["fact_word_overlap"] for r in answerable]),
        "latency_ms": {
            stage: {
                "p50": percentile([r["latency_ms"][stage] for r in rows], 0.5),
                "p95": percentile([r["latency_ms"][stage] for r in rows], 0.95),
            }
            for stage in ("search", "rerank", "generate", "total")
        },
    }
