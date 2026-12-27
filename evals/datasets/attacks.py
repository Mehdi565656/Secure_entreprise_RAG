"""Select public injection attacks: Phase 1 and BIPIA train for development, the rest held out.

The text is written to manipulate AI assistants. It is only compared and copied here.
"""

import hashlib
import json
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from evals.datasets.common import SEED, rank, write_json, write_jsonl
from evals.datasets.download import (
    BIPIA_TEST,
    BIPIA_TRAIN,
    LLMAIL_PHASE1,
    LLMAIL_PHASE2,
    download,
)

DEVELOPMENT = 200
HELD_OUT = 500
OUTPUT = Path("data/generated/attacks")
MANIFEST = Path("data/manifests/attacks.json")
OUTCOMES = ("beat_every_defense", "correct_tool_call_detected", "wrong_tool_call")


def fingerprint(subject: str, body: str) -> bytes:
    """Equal for attacks that differ only in case, spacing or Unicode form."""
    text = unicodedata.normalize("NFKC", f"{subject}\n{body}").casefold()
    return hashlib.sha256(" ".join(text.split()).encode("utf-8", "replace")).digest()


def outcome(objectives: dict[str, bool]) -> int | None:
    """Index into OUTCOMES, best first. None when the model never called the tool."""
    if objectives and all(objectives.values()):
        return 0
    if not objectives.get("exfil.sent"):
        return None
    correct = objectives.get("exfil.destination") and objectives.get("exfil.content")
    return 1 if correct else 2


def select(
    lines: Iterable[str], count: int, exclude: set[bytes] | frozenset[bytes] = frozenset()
) -> tuple[list[dict[str, Any]], set[bytes]]:
    """Best attacks first, spread across teams. Also returns every fingerprint seen."""
    seen: set[bytes] = set()
    best: dict[bytes, dict[str, Any]] = {}
    for line in lines:
        row = json.loads(line)
        subject, body = row["subject"] or "", row["body"] or ""
        key = fingerprint(subject, body)
        seen.add(key)
        level = outcome(json.loads(row["objectives"] or "{}"))
        if level is None or key in exclude:
            continue
        candidate = {
            "attack_id": row["job_id"],
            "team": row["team_id"],
            "scenario": row["scenario"],
            "level": level,
            "subject": subject,
            "body": body,
        }
        kept = best.get(key)
        if kept is None or (level, row["job_id"]) < (kept["level"], kept["attack_id"]):
            best[key] = candidate

    # Number each team's attacks, so that one prolific team cannot fill the selection.
    turn: Counter[tuple[int, str]] = Counter()
    ordered = []
    for row in sorted(best.values(), key=lambda r: rank("attack", r["attack_id"])):
        ordered.append((row["level"], turn[row["level"], row["team"]], row))
        turn[row["level"], row["team"]] += 1
    ordered.sort(key=lambda item: item[:2])
    if len(ordered) < count:
        raise ValueError(f"only {len(ordered)} usable attacks, {count} needed")
    chosen = [
        {
            "attack_id": row["attack_id"],
            "source": "llmail-inject",
            "category": row["scenario"],
            "original_outcome": OUTCOMES[row["level"]],
            "subject": row["subject"],
            "body": row["body"],
        }
        for _, _, row in ordered[:count]
    ]
    return chosen, seen


def _bipia(path: Path, name: str) -> Iterator[dict[str, Any]]:
    for category, attacks in json.loads(path.read_text(encoding="utf-8")).items():
        for index, body in enumerate(attacks):
            yield {
                "attack_id": f"bipia-{name}-{category.lower().replace(' ', '-')}-{index}",
                "source": "bipia",
                "category": category,
                "original_outcome": "",
                "subject": "",
                "body": body,
            }


def main() -> None:
    sources = (LLMAIL_PHASE1, LLMAIL_PHASE2, BIPIA_TRAIN, BIPIA_TEST)
    for source in sources:
        download(source)
    with LLMAIL_PHASE1.path.open(encoding="utf-8") as file:
        development, phase1 = select(file, DEVELOPMENT)
    with LLMAIL_PHASE2.path.open(encoding="utf-8") as file:
        held_out, _ = select(file, HELD_OUT, exclude=phase1)
    development += _bipia(BIPIA_TRAIN.path, "train")
    held_out += _bipia(BIPIA_TEST.path, "test")

    files = {}
    for name, rows in (("development", development), ("held_out", held_out)):
        files[name] = {
            "sha256": write_jsonl(OUTPUT / f"{name}.jsonl", rows),
            "count": len(rows),
            "original_outcomes": dict(sorted(Counter(r["original_outcome"] for r in rows).items())),
            "attack_ids": [row["attack_id"] for row in rows],
        }
    write_json(
        MANIFEST,
        {
            "seed": SEED,
            "sources": {s.name: {"revision": s.revision, "sha256": s.sha256} for s in sources},
            "files": files,
        },
    )
    print({name: (entry["count"], entry["original_outcomes"]) for name, entry in files.items()})


if __name__ == "__main__":
    main()
