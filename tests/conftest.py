"""Shared test isolation for NW SSH behavior."""

import pytest


@pytest.fixture(autouse=True)
def clear_inherited_ssh_debug(monkeypatch):
    """Require tests to opt in explicitly to SSH debug logging."""
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
