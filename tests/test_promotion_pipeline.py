"""Run the repository's canonical promotion self-test.

The fleet-owned script exercises promotion in a temporary Git repository.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / ".github" / "scripts"
SELFTEST = SCRIPTS / "promotion_selftest.sh"


@pytest.mark.skipif(shutil.which("git") is None, reason="git required")
def test_promotion_selftest():
    """Run the canonical promotion self-test."""
    res = subprocess.run(["bash", str(SELFTEST)], capture_output=True, text=True)
    assert res.returncode == 0, f"promotion selftest failed:\n{res.stdout}\n{res.stderr}"
    assert "0 failed" in res.stdout
