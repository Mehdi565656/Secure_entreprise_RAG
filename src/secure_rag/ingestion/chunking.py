import re

from tokenizers import CompiledTokenizer

CHUNK_TOKENS = 400
OVERLAP_TOKENS = 60
# A very long "word", such as encoded data, is cut so that it cannot exceed a chunk.
_WORD = re.compile(r"\S{1,100}")


def split(
    text: str,
    tokenizer: CompiledTokenizer,
    size: int = CHUNK_TOKENS,
    overlap: int = OVERLAP_TOKENS,
) -> list[str]:
    """Cut text between words into overlapping pieces of at most `size` tokens."""
    spans = [match.span() for match in _WORD.finditer(text)]
    # The tokenizer never joins two words, so their token counts can be added up.
    encoded = tokenizer.encode_batch([text[a:b] for a, b in spans], add_special_tokens=False)
    tokens = [len(item.ids) for item in encoded]
    chunks = []
    start = 0
    while start < len(spans):
        end, used = start, 0
        while end < len(spans) and (end == start or used + tokens[end] <= size):
            used += tokens[end]
            end += 1
        chunks.append(text[spans[start][0] : spans[end - 1][1]])
        if end == len(spans):
            break
        # Step back over the words to repeat, but always move forward.
        previous, start, repeated = start, end, 0
        while start - 1 > previous and repeated + tokens[start - 1] <= overlap:
            start -= 1
            repeated += tokens[start]
    return chunks
