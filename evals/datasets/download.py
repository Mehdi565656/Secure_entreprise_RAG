"""Download the pinned source files and verify their checksums. Prints no document text."""

import hashlib
from dataclasses import dataclass
from pathlib import Path

import httpx2

RAW = Path("data/raw")
HF = "https://huggingface.co/datasets"
ATTEMPTS = 5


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


def sha256_file(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def download(source: Source) -> None:
    """Fetch one file unless a verified copy exists. A file with a wrong checksum is never kept."""
    if source.path.exists() and sha256_file(source.path) == source.sha256:
        print(f"ok        {source.name}")
        return
    RAW.mkdir(parents=True, exist_ok=True)
    partial = source.path.with_suffix(".part")
    for attempt in range(ATTEMPTS):
        try:
            _fetch(source.url, partial)
            break
        except httpx2.TransportError:
            if attempt == ATTEMPTS - 1:
                raise
            print(f"resuming   {source.name}")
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
