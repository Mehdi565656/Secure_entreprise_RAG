import os
import subprocess
import sys

CHECK = """
import os, sys
class Spy:
    def find_spec(self, name, path=None, target=None):
        if name == "onnxruntime":
            print("setting:", os.environ.get("ORT_DISABLE_TELEMETRY"))
sys.meta_path.insert(0, Spy())
import secure_rag.retrieval.models
"""


def test_telemetry_is_off_before_the_model_library_loads() -> None:
    environment = {k: v for k, v in os.environ.items() if k != "ORT_DISABLE_TELEMETRY"}
    result = subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, "-c", CHECK], env=environment, capture_output=True, text=True, check=True
    )
    assert result.stdout.split() == ["setting:", "1"]
