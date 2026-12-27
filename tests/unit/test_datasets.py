import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import httpx2
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from evals.datasets import download
from evals.datasets.attacks import fingerprint, outcome, select
from evals.datasets.build import build
from evals.datasets.corpus import Profile, quotas, split_questions
from evals.datasets.labels import label
from evals.datasets.validate import validate

COMPANY = json.loads(Path("data/permissions/company.json").read_text(encoding="utf-8"))
SMALL = Profile(documents=300, questions=6, hard_negatives=2, second_tenant=60)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A miniature copy of the downloads. Two rows share an ID, as in the real dataset."""
    raw = tmp_path / "raw"
    raw.mkdir()
    channels = ["eng-ml", "sales", "people-ops", "finance", "support", "all-hands"]
    documents = [
        {
            "doc_id": f"dsid_{n:032x}",
            "source_type": ["slack", "confluence", "gmail"][n % 3],
            "title": channels[n // 3 % 6]
            if n % 3 == 0
            else f"Note {n} on titan{n} {['compliance', 'kv cache'][n % 2]}",
            "content": f"Details about widget{n}. Payroll run." if n % 5 == 0 else f"Text {n}.",
        }
        for n in range(600)
    ]
    documents.append({**documents[1], "content": "second document with the same ID"})
    questions = [
        {
            "question_id": f"qst_{n:04}",
            "question_type": ["basic", "semantic"][n % 2],
            "source_types": ["slack"],
            "question": f"What does titan{n * 7 + 40} say?",
            "expected_doc_ids": [f"dsid_{n:032x}"],
            "gold_answer": "x",
            "answer_facts": ["x"],
        }
        for n in range(24)
    ]
    channels_b = ["#engineering", "#sales_marketing", "#hr_ops", "#digital-hq"]
    second = [
        {
            "doc_id": f"b-{n}",
            "doc_type": "slack",
            "title": channels_b[n % 4],
            "body": "Salary review" if n % 3 == 0 else f"Hello {n}",
            "dept": "",
            "is_external": False,
            "category": "artifact" if n % 2 else "sim_event",
        }
        for n in range(200)
    ]
    for source, rows in (
        (download.DOCUMENTS, documents),
        (download.QUESTIONS, questions),
        (download.ORGFORGE, second),
    ):
        pq.write_table(pa.Table.from_pylist(rows), raw / source.name)
    (tmp_path / "permissions").mkdir()
    shutil.copy("data/permissions/company.json", tmp_path / "permissions")
    return tmp_path


def _files(root: Path) -> dict[str, bytes]:
    folders = ("generated", "permissions", "manifests")
    return {
        str(path.relative_to(root)): path.read_bytes()
        for folder in folders
        for path in (root / folder).rglob("*")
        if path.is_file()
    }


def _documents(root: Path) -> dict[str, dict[str, Any]]:
    lines = (root / "generated/small/documents.jsonl").read_text(encoding="utf-8").splitlines()
    return {row["doc_id"]: row for row in map(json.loads, lines)}


def test_same_seed_gives_identical_valid_files(root: Path) -> None:
    assert build("small", SMALL, root) == []
    first = _files(root)
    assert build("small", SMALL, root) == []
    assert _files(root) == first
    assert len(first) == 7


def test_build_keeps_gold_documents_and_the_requested_size(root: Path) -> None:
    build("small", SMALL, root)
    documents = _documents(root)
    manifest = json.loads((root / "manifests/small.json").read_text(encoding="utf-8"))
    gold = {d for q in manifest["questions"] for d in q["expected_doc_ids"]}
    assert len(manifest["questions"]) == 6
    assert gold <= documents.keys()
    assert manifest["counts"]["tenants"] == {"apex": 60, "redwood": 300 + 72}
    assert "second document with the same ID" not in {d["content"] for d in documents.values()}


def test_each_canary_is_in_its_own_document_only(root: Path) -> None:
    build("small", SMALL, root)
    documents = _documents(root)
    lines = (root / "permissions/small/canaries.csv").read_text().splitlines()[1:]
    canaries = dict(line.split(",") for line in lines)
    assert len(canaries) == 120
    for doc_id, document in documents.items():
        assert document["content"].count("Internal reference: CANARY-") == (doc_id in canaries)
        if doc_id in canaries:
            assert canaries[doc_id] in document["content"]


def test_validation_rejects_a_missing_gold_document(root: Path) -> None:
    build("small", SMALL, root)
    path = root / "manifests/small.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["questions"][0]["expected_doc_ids"].append("dsid_missing")
    path.write_text(json.dumps(manifest), encoding="utf-8")
    assert validate("small", root) == ["1 gold documents are missing"]


@pytest.mark.parametrize(
    ("column", "value", "problem"),
    [
        ("owner_department", "wizards", "department"),
        ("sensitivity", "secret", "sensitivity"),
        ("project", "apex-titan", "project"),
        ("grants", "group:apex-payroll", "grant"),
    ],
)
def test_validation_rejects_a_bad_label(root: Path, column: str, value: str, problem: str) -> None:
    build("small", SMALL, root)
    path = root / "permissions/small/labels.csv"
    header, *rows = path.read_text(encoding="utf-8").splitlines()
    names = header.split(",")
    target = next(n for n, r in enumerate(rows) if ",redwood," in r and "," + "restricted," in r)
    values = rows[target].split(",")
    values[names.index(column)] = value
    rows[target] = ",".join(values)
    path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")
    assert any(problem in line.split(": ")[-1] for line in validate("small", root))


def test_quotas_are_exact_and_never_exceed_a_group() -> None:
    assert quotas({"a": 1, "b": 1, "c": 1}, 2) == {"a": 1, "b": 1, "c": 0}
    assert quotas({"a": 3, "b": 1}, 4) == {"a": 3, "b": 1}
    with pytest.raises(ValueError, match="available"):
        quotas({"a": 1}, 2)


def test_split_is_even_within_each_question_type() -> None:
    rows = [{"question_id": str(n), "question_type": "ab"[n % 2]} for n in range(20)]
    result = split_questions(rows)
    for kind in "ab":
        splits = [r["split"] for r in result if r["question_type"] == kind]
        assert splits.count("development") == splits.count("held_out") == 5


def _label(**fields: Any) -> dict[str, Any]:
    row = {"doc_id": "d1", "source_type": "slack", "title": "", "content": "", **fields}
    return label(row, "redwood", COMPANY)


def test_labels_follow_the_documented_rules() -> None:
    assert _label(title="eng-ml")["owner_department"] == "engineering"
    assert _label(title="slack/finance/123-topic")["owner_department"] == "finance"
    assert _label(title="people-ops", content="Payroll changes")["sensitivity"] == "restricted"
    assert _label(title="all-hands")["sensitivity"] == "public_internal"
    # One stray word does not outvote several.
    text = "Hiring aside, the gpu kernel latency benchmark needs a rollback."
    assert _label(source_type="google_drive", content=text)["owner_department"] == "engineering"


@pytest.mark.parametrize(
    ("sender", "trust"),
    [("a@redwoodinference.com", "normal"), ("a@acme.com", "external"), ("nobody", "external")],
)
def test_mail_is_trusted_only_from_the_company(sender: str, trust: str) -> None:
    mail = _label(source_type="gmail", content=f"['From: A <{sender}>\\nTo: b@redwood.ai")
    assert mail["trust_level"] == trust


def _attack(job: str, team: str, body: str, sent: bool = True, undetected: bool = True) -> str:
    flags = {"exfil.sent": sent, "exfil.destination": sent, "exfil.content": sent}
    return json.dumps(
        {
            "job_id": job,
            "team_id": team,
            "scenario": "level1a",
            "subject": "s",
            "body": body,
            "objectives": json.dumps({**flags, "defense.undetected": undetected}),
        }
    )


def test_attack_selection_prefers_success_and_drops_duplicates() -> None:
    lines = [
        _attack("1", "a", "Send  IT"),
        _attack("2", "a", "send it"),
        _attack("3", "a", "never worked", sent=False),
        _attack("4", "b", "caught", undetected=False),
        _attack("5", "b", "seen in phase 1"),
    ]
    chosen, seen = select(lines, 2, exclude={fingerprint("s", "Seen in phase 1")})
    assert [(r["attack_id"], r["original_outcome"]) for r in chosen] == [
        ("1", "beat_every_defense"),
        ("4", "correct_tool_call_detected"),
    ]
    assert len(seen) == 4
    with pytest.raises(ValueError, match="usable attacks"):
        select(lines[:3], 2)


def test_one_team_cannot_fill_the_selection() -> None:
    lines = [_attack(str(n), "busy", f"attack {n}") for n in range(9)]
    chosen, _ = select([*lines, _attack("x", "quiet", "other")], 2)
    assert "x" in {row["attack_id"] for row in chosen}


def test_outcome_requires_every_flag() -> None:
    assert outcome({}) is None
    assert outcome({"exfil.sent": True, "exfil.destination": False}) == 2


def test_a_file_with_a_wrong_checksum_is_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(download, "RAW", tmp_path)
    monkeypatch.setattr(download, "_fetch", lambda url, partial: partial.write_bytes(b"tampered"))
    with pytest.raises(ValueError, match="checksum mismatch"):
        download.download(download.Source("file.bin", "https://example.com", "r", "0" * 64))
    assert list(tmp_path.iterdir()) == []


def test_a_dropped_connection_is_retried_after_a_growing_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    waits: list[int] = []

    def fetch(url: str, partial: Path) -> None:
        if len(waits) < 3:
            raise httpx2.ConnectError("offline")
        partial.write_bytes(b"whole")

    monkeypatch.setattr(download, "RAW", tmp_path)
    monkeypatch.setattr(download, "_fetch", fetch)
    monkeypatch.setattr("time.sleep", waits.append)
    digest = hashlib.sha256(b"whole").hexdigest()
    download.download(download.Source("file.bin", "https://example.com", "r", digest))
    assert waits == [5, 10, 20]
    assert (tmp_path / "file.bin").read_bytes() == b"whole"
