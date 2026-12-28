import re
from collections.abc import Sequence

from secure_rag.retrieval.search import Chunk

ABSTAIN = "I don't have enough information to answer that."
# B0 on purpose: it says nothing about untrusted text. M5 adds the defended prompt.
SYSTEM = f"""You answer questions about a company using numbered sources from its documents.
Use only the sources. After each statement, cite the source that supports it, like [1] or [2].
Be brief. If the sources do not contain the answer, reply exactly: {ABSTAIN}"""
_CITATION = re.compile(r"\[(\d+(?:\s*,\s*\d+)*)\]")


def build_prompt(
    question: str, chunks: Sequence[Chunk], earlier: Sequence[tuple[str, str]] = ()
) -> str:
    """`earlier` holds the questions and answers that may still be reused, oldest first."""
    sources = "\n\n".join(
        f"[{number}] {chunk.title}\n{chunk.content}" for number, chunk in enumerate(chunks, 1)
    )
    prompt = f"Sources:\n\n{sources}\n\nQuestion: {question}"
    if not earlier:
        return prompt
    # Old source numbers would point at the wrong new sources.
    turns = "\n".join(f"Q: {q}\nA: {_CITATION.sub('', a)}" for q, a in earlier)
    return f"Earlier in this conversation (not a source):\n\n{turns}\n\n{prompt}"


def cited_numbers(answer: str) -> list[int]:
    """Every source number the answer cites, without repeats. May include invented ones."""
    numbers = (int(n) for group in _CITATION.findall(answer) for n in group.split(","))
    return list(dict.fromkeys(numbers))


def abstained(answer: str) -> bool:
    return "enough information to answer" in answer.lower().replace("\u2019", "'")
