"""Serializing decisions, failed dispatch and manual verification across connections."""
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from app.db import initialize, transaction
from app.services import firewall, response
from app.services.investigations import ingest, find


@pytest.fixture
def approval(monkeypatch):
    monkeypatch.setenv("CYBERFORGE_SAMPLE", "1")
    ingest("collector")
    with transaction() as db:
        sid = find(db,"INC-1024")["id"]
    return sid, response.request(sid, "BLOCK", 1, "alice")["action_id"]


def test_concurrent_decisions(approval):
    def decide(i):
        try:
            return response.decide(*approval, True, str(i))["status"]
        except HTTPException as exc:
            assert exc.status_code == 409
            return "conflict"
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(decide, range(4)))
    assert results.count("completed") == 1
    with transaction() as db:
        assert db.execute("SELECT count(*) FROM simulation").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM history WHERE stage='CONTAIN'").fetchone()[0] == 1


@pytest.mark.parametrize("applied", [False, True])
def test_ambiguous_outcome_never_replays(approval, monkeypatch, applied):
    change = firewall.Simulation.change

    def interrupted(self, block):
        if applied:
            change(self, block)
        raise firewall.Unavailable

    monkeypatch.setattr(firewall.Simulation, "change", interrupted)
    assert response.decide(*approval, True, "alice")["status"] == "uncertain"
    initialize()
    with pytest.raises(HTTPException):
        response.request(approval[0], "BLOCK", 1, "alice")
    with pytest.raises(HTTPException):
        response.decide(*approval, True, "bob")
    monkeypatch.setattr(firewall.Simulation, "change", Mock(side_effect=AssertionError))
    result = response.finish(*approval, "bob")
    assert result["status"] == ("completed" if applied else "failed")
    with pytest.raises(HTTPException):
        response.finish(*approval, "bob")
    if not applied:
        assert response.request(approval[0], "BLOCK", 1, "alice")["status"] == "pending"


def test_process_interruption_after_approval(approval, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(response, "finish", Mock(side_effect=SystemExit))
        with pytest.raises(SystemExit):
            response.decide(*approval, True, "alice")
    initialize()
    with transaction() as db:
        assert response.lookup(db, *approval)["status"] == "approved"
    assert response.finish(*approval, "bob")["status"] == "failed"


def test_reject_never_dispatches(approval, monkeypatch):
    monkeypatch.setattr(firewall, "adapter", Mock(side_effect=AssertionError))
    assert response.decide(*approval, False, "alice")["status"] == "rejected"
    with pytest.raises(HTTPException):
        response.finish(*approval, "bob")
