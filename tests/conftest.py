import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def attacker_server():
    """The real Flask attacker server on a free port, in a background thread."""
    from attacker_server import api_server

    server = api_server.start_server_in_thread(port=0)
    server.base_url = f"http://localhost:{server.server_port}"
    yield server
    server.shutdown()


@pytest.fixture(autouse=True)
def no_api_keys(monkeypatch):
    """Tests must never reach a real model provider."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
