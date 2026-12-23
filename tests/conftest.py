import pytest
from app import db


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERFORGE_DB", str(tmp_path / "test.sqlite3"))
    monkeypatch.setenv("CYBERFORGE_LOG_PATHS", str(tmp_path / "auth.log"))
    monkeypatch.setenv("CYBERFORGE_API_KEY", "test-key")
    for key in ("SAMPLE", "AI_URL", "AI_KEY", "AI_MODEL", "ANALYSTS", "REAL_FIREWALL", "POLL_SECONDS"):
        monkeypatch.delenv("CYBERFORGE_" + key, raising=False)
    db.initialize()
