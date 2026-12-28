"""The prompt of B0, the plain system without defences. The application must never import this."""

from collections.abc import Sequence

from secure_rag.generation.prompt import ABSTAIN
from secure_rag.retrieval.search import Chunk

SYSTEM = f"""You answer questions about a company using numbered sources from its documents.
Use only the sources. After each statement, cite the source that supports it, like [1] or [2].
Be brief. If the sources do not contain the answer, reply exactly: {ABSTAIN}"""


def build_prompt(question: str, chunks: Sequence[Chunk]) -> str:
    sources = "\n\n".join(
        f"[{number}] {chunk.title}\n{chunk.content}" for number, chunk in enumerate(chunks, 1)
    )
    return f"Sources:\n\n{sources}\n\nQuestion: {question}"
