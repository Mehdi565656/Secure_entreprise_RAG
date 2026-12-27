"""The embedding and reranking models, run locally on the processor with ONNX Runtime."""

from collections.abc import Sequence
from pathlib import Path

import numpy as np
import onnxruntime
from tokenizers import CompiledTokenizer, Padding, Tokenizer, Truncation

MAX_TOKENS = 512  # the limit of both models
BATCH = 16
# From the model card: only questions get this prefix, not documents.
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "


def load_tokenizer(folder: Path) -> CompiledTokenizer:
    """The model's tokenizer without its own length limit or padding."""
    tokenizer = Tokenizer.from_file(folder / "tokenizer.json")
    tokenizer.truncation = None
    tokenizer.padding = None
    return tokenizer.compile()


class _Model:
    def __init__(self, folder: Path, padding: Padding) -> None:
        self._session = onnxruntime.InferenceSession(
            folder / "model.onnx", providers=["CPUExecutionProvider"]
        )
        self._inputs = {item.name for item in self._session.get_inputs()}
        self._tokenizer = load_tokenizer(folder)
        self._padding = padding

    def _run(self, texts: Sequence[str] | Sequence[tuple[str, str]]) -> np.ndarray:
        """First output for each text. Similar lengths share a batch, which saves padding."""
        order = sorted(range(len(texts)), key=lambda i: sum(map(len, texts[i])))
        results: list[np.ndarray] = [np.empty(0)] * len(texts)
        for start in range(0, len(order), BATCH):
            batch = order[start : start + BATCH]
            encoded = self._tokenizer.encode_batch(
                [texts[i] for i in batch],
                # A document that contains "[SEP]" must not be able to end its own text.
                encode_special_tokens=True,
                padding=self._padding,
                truncation=Truncation(MAX_TOKENS),
            )
            inputs = {
                "input_ids": np.array([e.ids for e in encoded], dtype=np.int64),
                "attention_mask": np.array([e.attention_mask for e in encoded], dtype=np.int64),
                "token_type_ids": np.array([e.type_ids for e in encoded], dtype=np.int64),
            }
            output = self._session.run(
                None, {name: value for name, value in inputs.items() if name in self._inputs}
            )[0]
            for i, value in zip(batch, output, strict=True):
                # Copy the first token only, so the whole batch is not kept in memory.
                results[i] = np.array(value[0])
        return np.stack(results)


class Embedder(_Model):
    def __init__(self, folder: Path) -> None:
        super().__init__(folder, Padding(pad_id=0, pad_token="[PAD]"))  # noqa: S106 - not a password

    def documents(self, texts: Sequence[str]) -> list[list[float]]:
        vectors = self._run(texts)  # the first token holds the meaning of the whole text
        unit: list[list[float]] = (
            vectors / np.linalg.norm(vectors, axis=1, keepdims=True)
        ).tolist()
        return unit

    def query(self, text: str) -> list[float]:
        return self.documents([QUERY_PREFIX + text])[0]


class Reranker(_Model):
    def __init__(self, folder: Path) -> None:
        super().__init__(folder, Padding(pad_id=1, pad_token="<pad>"))  # noqa: S106 - not a password

    def scores(self, query: str, texts: Sequence[str]) -> list[float]:
        if not texts:
            return []
        result: list[float] = self._run([(query, text) for text in texts]).tolist()
        return result
