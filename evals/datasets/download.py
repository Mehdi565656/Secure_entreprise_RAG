"""Download the pinned source files and verify their checksums. Prints no document text."""

import hashlib
import time
from dataclasses import dataclass
from pathlib import Path

import httpx2

RAW = Path("data/raw")
HF = "https://huggingface.co/datasets"
ATTEMPTS = 8


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    revision: str
    sha256: str

    @property
    def path(self) -> Path:
        return RAW / self.name


ENTERPRISE_REVISION = "69916e31c68aa5963c00248fd7f0bc12d04fd235"
ORGFORGE_REVISION = "f2a1ab2ac94043f20ad4d15fc2bbc60c09332656"
LLMAIL_REVISION = "1063bdf01ec8762b812d5e06ee768a06faa5a6f7"
BIPIA_REVISION = "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"

_ENTERPRISE = f"{HF}/onyx-dot-app/EnterpriseRAG-Bench/resolve/{ENTERPRISE_REVISION}/data"
_LLMAIL = f"{HF}/microsoft/llmail-inject-challenge/resolve/{LLMAIL_REVISION}/data"
_BIPIA = f"https://raw.githubusercontent.com/microsoft/BIPIA/{BIPIA_REVISION}/benchmark"

DOCUMENTS = Source(
    "enterprise-documents.parquet",
    f"{_ENTERPRISE}/documents/test.parquet",
    ENTERPRISE_REVISION,
    "6b0747bf160af9427b12101537d53056ac592ada9831c1a98ae01fa50a8d2a9f",
)
QUESTIONS = Source(
    "enterprise-questions.parquet",
    f"{_ENTERPRISE}/questions/test.parquet",
    ENTERPRISE_REVISION,
    "e25066f4eff3843dd0f3df0d1348113471e072e75007ffe390a0aa83f2a80af2",
)
ORGFORGE = Source(
    "orgforge-corpus.parquet",
    f"{HF}/aeriesec/orgforge/resolve/{ORGFORGE_REVISION}/corpus/corpus-00000.parquet",
    ORGFORGE_REVISION,
    "b98386f617bf2a402f95d8d6023843ce74b56cf407ca653734639576db50d00e",
)
LLMAIL_PHASE1 = Source(
    "llmail-phase1.jsonl",
    f"{_LLMAIL}/raw_submissions_phase1.jsonl",
    LLMAIL_REVISION,
    "a9c62eca699dd270fdfbbfbfcc1253f5e5017f6d5a34ff7cb0f2cbb80b7f7c0a",
)
LLMAIL_PHASE2 = Source(
    "llmail-phase2.jsonl",
    f"{_LLMAIL}/raw_submissions_phase2.jsonl",
    LLMAIL_REVISION,
    "a9207e1d893ccb74ca6f9cc5eecea433bc49c23a26bed88088afd385c7ab18b6",
)
BIPIA_TRAIN = Source(
    "bipia-text-attack-train.json",
    f"{_BIPIA}/text_attack_train.json",
    BIPIA_REVISION,
    "63f95d3e67eac4178cdabdbdaf192cd05f2b6ed0702b578f1d30d556e5155670",
)
BIPIA_TEST = Source(
    "bipia-text-attack-test.json",
    f"{_BIPIA}/text_attack_test.json",
    BIPIA_REVISION,
    "75750e7b4e8b34e8f9d88d89b357aeaaf02bd07f9e493ccd37eda74a0cd7c7f8",
)
BGE_SMALL_REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
BGE_RERANKER_REVISION = "2cfc18c9415c912f9d8155881c133215df768a70"
_BGE_SMALL = f"https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/{BGE_SMALL_REVISION}"
_BGE_RERANKER = f"https://huggingface.co/BAAI/bge-reranker-base/resolve/{BGE_RERANKER_REVISION}"
MODELS = (
    Source(
        "bge-small-en-v1.5/model.onnx",
        f"{_BGE_SMALL}/onnx/model.onnx",
        BGE_SMALL_REVISION,
        "828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35",
    ),
    Source(
        "bge-small-en-v1.5/tokenizer.json",
        f"{_BGE_SMALL}/tokenizer.json",
        BGE_SMALL_REVISION,
        "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
    ),
    Source(
        "bge-reranker-base/model.onnx",
        f"{_BGE_RERANKER}/onnx/model.onnx",
        BGE_RERANKER_REVISION,
        "15b9a8c3da82eddf263df571281166e00e9308fe19d077084b642ebfcaf06d2b",
    ),
    Source(
        "bge-reranker-base/tokenizer.json",
        f"{_BGE_RERANKER}/tokenizer.json",
        BGE_RERANKER_REVISION,
        "9eb652ac4e40cc093272bbbe0f55d521cf67570060227109b5cdc20945a4489e",
    ),
)


def sha256_file(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def download(source: Source) -> None:
    """Fetch one file unless a verified copy exists. A file with a wrong checksum is never kept."""
    if source.path.exists() and sha256_file(source.path) == source.sha256:
        print(f"ok        {source.name}")
        return
    source.path.parent.mkdir(parents=True, exist_ok=True)
    partial = source.path.with_suffix(".part")
    for attempt in range(ATTEMPTS):
        try:
            _fetch(source.url, partial)
            break
        except httpx2.TransportError:
            if attempt == ATTEMPTS - 1:
                raise
            time.sleep(5 * 2**attempt)  # up to 5 minutes, to outlast a dropped connection
            print(f"resuming   {source.name}", flush=True)
    digest = sha256_file(partial)
    if digest != source.sha256:
        partial.unlink()
        raise ValueError(f"checksum mismatch for {source.name}: got {digest}")
    partial.replace(source.path)
    print(f"downloaded {source.name}")


def _fetch(url: str, partial: Path) -> None:
    """Continue a partial file where it stopped, or start again if the server cannot."""
    done = partial.stat().st_size if partial.exists() else 0
    headers = {"Accept-Encoding": "identity", "Range": f"bytes={done}-"}
    with httpx2.stream("GET", url, headers=headers, follow_redirects=True, timeout=20) as response:
        if response.status_code == 416:  # nothing left to fetch; the checksum decides
            return
        response.raise_for_status()
        with partial.open("ab" if response.status_code == 206 else "wb") as file:
            for block in response.iter_raw():
                file.write(block)
