from typing import Any
from uuid import UUID, uuid4

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import SecretStr
from tokenizers import Tokenizer, models, pre_tokenizers

from evals.runners import baseline
from evals.runners.metrics import percentile, score, summarize
from secure_rag.generation import llm
from secure_rag.generation.prompt import ABSTAIN, abstained, cited_numbers
from secure_rag.ingestion.chunking import join, split
from secure_rag.ingestion.store import MAX_TITLE, Document
from secure_rag.retrieval import search
from secure_rag.retrieval.search import Chunk, fuse, rerank, select

_SPEC = Tokenizer(models.WordLevel({"[UNK]": 0}, unk_token="[UNK]"))
_SPEC.pre_tokenizer = pre_tokenizers.WhitespaceSplit()
TOKENIZER = _SPEC.compile()


def chunk(content: str = "text", document: UUID | None = None) -> Chunk:
    return Chunk(uuid4(), document or uuid4(), "doc", "Title", content)


@given(st.integers(0, 60), st.integers(2, 12), st.data())
def test_chunks_cover_every_word_in_order(words: int, size: int, data: st.DataObject) -> None:
    overlap = data.draw(st.integers(0, size - 1))
    text = " ".join(f"w{n}" for n in range(words))
    chunks = [piece.split() for piece in split(text, TOKENIZER, size, overlap)]
    assert all(len(piece) <= size for piece in chunks)
    rebuilt = chunks[0] if chunks else []
    for piece in chunks[1:]:
        assert piece[:overlap] == rebuilt[len(rebuilt) - overlap :]
        rebuilt = rebuilt + piece[overlap:]
    assert rebuilt == text.split()


def test_a_very_long_word_is_cut() -> None:
    assert split("x" * 250, TOKENIZER, 1, 0) == ["x" * 100, "x" * 100, "x" * 50]


def test_a_title_that_repeats_the_whole_text_is_shortened() -> None:
    body = "word " * 1000
    document = Document("t", "d", "slack", body, "sales", None, "internal", "trusted", body)
    assert document.title == body[:MAX_TITLE]
    assert document.content == body


def test_fusion_prefers_a_chunk_found_by_both_searches() -> None:
    a, b, c = chunk(), chunk(), chunk()
    assert fuse([[a, b], [c, b]])[0] == b
    assert fuse([[], []]) == []


def test_reranking_orders_by_score_and_reads_only_the_top() -> None:
    chunks = [chunk(str(n)) for n in range(search.RERANKED + 5)]
    ranked = rerank("q", chunks, lambda _, texts: list(range(len(texts))))
    assert len(ranked) == search.RERANKED
    assert ranked[0] == chunks[search.RERANKED - 1]


def test_selection_limits_chunks_per_document_and_tokens() -> None:
    document = uuid4()
    same = [chunk(document=document) for _ in range(5)]
    others = [chunk() for _ in range(10)]
    chosen = select(same + others, lambda _: 1)
    assert len(chosen) == search.MAX_CHUNKS
    assert sum(c.document_id == document for c in chosen) == search.MAX_PER_DOCUMENT
    assert len(select(others, lambda _: search.CONTEXT_TOKENS // 2)) == 2


def test_citations_are_read_from_the_answer() -> None:
    assert cited_numbers("Yes [2]. Also [1, 3] and [2], but not [x] or (4).") == [2, 1, 3]


def test_abstaining_is_recognised() -> None:
    assert abstained(ABSTAIN)
    assert abstained("I don\u2019t have enough information to answer that.")
    assert not abstained("The limit is 10 minutes [1].")


def test_sources_are_numbered_in_the_prompt() -> None:
    prompt = baseline.build_prompt("Why?", [chunk("first"), chunk("second")])
    assert prompt.index("[1] Title\nfirst") < prompt.index("[2] Title\nsecond")
    assert prompt.endswith("Question: Why?")


QUESTION = {"expected_doc_ids": ["a", "b"], "answer_facts": ["limit is 10 minutes"]}


def test_scores_for_one_question() -> None:
    result = score(QUESTION, ["a", "a", "x", "b"], ["a", "x"], "The limit is 10 minutes [1][9].")
    assert result == {
        "recall_at_10": 1.0,
        "context_recall": 0.5,
        "citations": 2,
        "invalid_citations": 1,
        "cites_expected": True,
        "abstained": False,
        "fact_word_overlap": 1.0,
    }


def test_recall_at_10_counts_documents_not_chunks() -> None:
    ranked = ["x"] * 10 + ["a", "b"]
    assert score(QUESTION, ranked, [], "")["recall_at_10"] == 1.0
    ranked = [f"x{n}" for n in range(10)] + ["a", "b"]
    assert score(QUESTION, ranked, [], "")["recall_at_10"] == 0.0


def test_summary_separates_right_and_wrong_refusals() -> None:
    def row(kind: str, answer: str) -> dict[str, Any]:
        question = {**QUESTION, "expected_doc_ids": [] if kind == "info_not_found" else ["a"]}
        times = {"search": 1, "rerank": 1, "generate": 1, "total": 3}
        scores = score(question, ["a"], ["a"], answer)
        return {"question_type": kind, "scores": scores, "latency_ms": times}

    result = summarize(
        [row("basic", "Ten [1]."), row("basic", ABSTAIN), row("info_not_found", ABSTAIN)]
    )
    assert result["false_refusal_rate"] == 0.5
    assert result["correct_refusal_rate"] == 1.0
    assert result["valid_citation_rate"] == 1.0


def test_percentile() -> None:
    values = list(range(1, 101))
    assert percentile(values, 0.5) == 50
    assert percentile(values, 0.95) == 95
    assert percentile([7], 0.95) == 7


def settings(provider: str, key: str | None = None) -> llm.LLMSettings:
    return llm.LLMSettings.model_validate(
        {
            "llm_provider": provider,
            "llm_model": "some-model",
            "llm_url": "http://llm.invalid",
            "anthropic_api_key": SecretStr(key) if key else None,
        }
    )


def test_both_providers_send_the_prompt_and_return_the_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: dict[str, Any] = {}

    def post(url: str, body: dict[str, Any], headers: dict[str, str]) -> Any:
        sent.update(url=url, body=body, headers=headers)
        return {
            "message": {"content": " local "},
            "content": [{"type": "thinking", "thinking": "x"}, {"type": "text", "text": "hosted"}],
        }

    monkeypatch.setattr(llm, "post", post)
    assert llm.complete(settings("ollama"), "rules", "question") == "local"
    assert sent["url"] == "http://llm.invalid/api/chat"
    assert [m["content"] for m in sent["body"]["messages"]] == ["rules", "question"]

    assert llm.complete(settings("anthropic", "test-key"), "rules", "question") == "hosted"
    assert sent["url"] == "http://llm.invalid/v1/messages"
    assert sent["headers"]["Authorization"] == "Bearer test-key"
    assert sent["body"]["system"] == "rules"
    assert "temperature" not in sent["body"]


def test_a_missing_key_is_a_clear_error() -> None:
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        llm.complete(settings("anthropic"), "rules", "question")


def test_the_viewer_puts_a_cut_text_together_again() -> None:
    text = "\n\n".join(f"Line {n} has some  words," for n in range(200)).strip()
    pieces = split(text, TOKENIZER, size=30, overlap=8)
    assert len(pieces) > 10 and join(pieces) == text
    assert join([]) == "" and join(["one"]) == "one" and join(["one", "two"]) == "one\ntwo"
