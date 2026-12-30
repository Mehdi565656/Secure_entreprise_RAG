import re
from pathlib import Path

import pytest

PAGES = [
    Path("README.md"),
    Path("THIRD_PARTY_NOTICES.md"),
    Path("data/README.md"),
    *sorted(Path("docs").glob("*.md")),
]


@pytest.mark.parametrize("page", PAGES, ids=str)
def test_every_link_leads_to_a_file(page: Path) -> None:
    links = re.findall(r"\]\(([^)#\s]+)", page.read_text(encoding="utf-8"))
    missing = [x for x in links if "://" not in x and not (page.parent / x).exists()]
    assert not missing


def test_the_security_report_names_real_tests() -> None:
    code = "".join(p.read_text(encoding="utf-8") for p in Path("tests/security").glob("*.py"))
    named = re.findall(r"`(test_\w+)`", Path("docs/security-report.md").read_text(encoding="utf-8"))
    assert named
    assert [name for name in named if f"def {name}(" not in code] == []
