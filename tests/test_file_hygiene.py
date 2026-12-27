"""Repo file-hygiene guard: tracked text files end with a newline.

Issue #426 (follow-up to #412): a fix diff dropped the trailing newline at
EOF in ``src/password_reset.py``; git reports that as ``\\ No newline at end
of file``. POSIX text-file conventions and most diff/lint tooling expect a
final newline, so this guard keeps that class of regression from landing
again — the review panel's follow-up that an earlier check should have
caught it.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _tracked_text_files():
    """Return (repo-relative path, bytes) for tracked non-empty text files.

    Binary files (a NUL byte in the first 8 KiB) and empty files are
    skipped: the trailing-newline rule does not apply to them.
    """
    res = subprocess.run(["git", "ls-files", "-z"], cwd=REPO_ROOT,
                         capture_output=True)
    if res.returncode != 0:
        pytest.skip("git ls-files unavailable (not a git checkout)")
    files = []
    for rel in filter(None, res.stdout.decode().split("\0")):
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if not data or b"\0" in data[:8192]:
            continue
        files.append((rel, data))
    return files


@pytest.mark.skipif(shutil.which("git") is None, reason="git required")
def test_tracked_files_end_with_newline():
    """Every tracked non-empty text file must end with ``\\n``.

    Fails with the offender list when a file's last byte is not a newline
    — the ``\\ No newline at end of file`` cosmetic regression tracked in
    issue #426.
    """
    offenders = [rel for rel, data in _tracked_text_files()
                 if not data.endswith(b"\n")]
    assert not offenders, (
        "tracked files missing trailing newline at EOF: "
        + ", ".join(offenders))