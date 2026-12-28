import json
from pathlib import Path

import pytest

from evals.runners.attacks import saved_results


def test_a_stopped_run_continues_and_a_finished_one_starts_again(tmp_path: Path) -> None:
    attacks = [{"attack_id": name} for name in "abc"]
    assert saved_results(tmp_path, attacks) == []
    lines = "".join(json.dumps(row) + "\n" for row in attacks[:2])
    (tmp_path / "results.jsonl").write_text(lines, encoding="utf-8")
    assert saved_results(tmp_path, attacks) == attacks[:2]
    with pytest.raises(SystemExit):
        saved_results(tmp_path, attacks[::-1])
    (tmp_path / "summary.json").touch()
    assert saved_results(tmp_path, attacks) == []
