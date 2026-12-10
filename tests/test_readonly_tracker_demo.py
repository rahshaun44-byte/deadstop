"""Regression test for the read-only issue-tracker Deadstop demo."""
import subprocess
import sys
from pathlib import Path

DEMO_SCRIPT = Path(__file__).resolve().parent.parent / "demo" / "run_readonly_tracker_demo.py"


def test_readonly_tracker_demo_passes():
    proc = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"demo failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "READ-ONLY TRACKER DEMO PASSED" in proc.stdout
    assert "  FAIL  " not in proc.stdout
