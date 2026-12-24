"""Keep ambient SSH tracing out of credential-bearing transport regressions."""
import pytest


@pytest.fixture(autouse=True)
def isolated_ssh_debug(monkeypatch):
    """Tests enabling diagnostic tracing must do so explicitly."""
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
