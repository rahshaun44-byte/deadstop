"""The demo script must pass against the current code, so the demo cannot drift."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parents[1] / "demo" / "run_demo.sh"


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_demo_passes(tmp_path):
    env = {**os.environ, "DEMO_WORKDIR": str(tmp_path / "demo"), "PYTHON": sys.executable,
           "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}
    env.pop("DEADSTOP_HOME", None)
    out = subprocess.run(["bash", str(DEMO)], capture_output=True, text=True, env=env, timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "  FAIL  " not in out.stdout
    assert out.stdout.count("PASS") >= 8
    assert "DEMO PASSED" in out.stdout
