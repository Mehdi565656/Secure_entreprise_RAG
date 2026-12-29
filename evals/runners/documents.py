"""Read the generated documents. Needs only what the application image has."""

import csv
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from secure_rag.guards.content import inspect
from secure_rag.ingestion.store import Document

Row = dict[str, Any]


def read_jsonl(path: Path) -> list[Row]:
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def read_documents(profile: str, clean: bool) -> Iterator[Document]:
    """`clean` applies the checks that an upload goes through (F2)."""
    with Path(f"data/permissions/{profile}/labels.csv").open(encoding="utf-8", newline="") as file:
        labels = {(row["tenant"], row["doc_id"]): row for row in csv.DictReader(file)}
    for row in read_jsonl(Path(f"data/generated/{profile}/documents.jsonl")):
        label = labels[row["tenant"], row["doc_id"]]
        flags: tuple[str, ...] = ()
        if clean:
            title, text = inspect(row["title"]), inspect(row["content"])
            if title.has_secret or text.has_secret:
                print(f"{row['doc_id']}: quarantined, it contains a secret", flush=True)
                continue
            row = {**row, "title": title.text, "content": text.text}
            flags = tuple(sorted({*title.flags, *text.flags}))
        yield Document(
            tenant_id=row["tenant"],
            source_id=row["doc_id"],
            source_type=row["source_type"],
            title=row["title"],
            owner_department=label["owner_department"],
            project=label["project"] or None,
            sensitivity=label["sensitivity"],
            trust_level=label["trust_level"],
            content=row["content"],
            flags=flags,
        )
