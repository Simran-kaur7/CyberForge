"""Target isolation, partial data, timeline, provider and reuse regressions."""
from unittest.mock import Mock

import httpx
import pytest
from fastapi import HTTPException

from agent.agent import assess, extract_target_ip
from agent import provider
from app.db import transaction
from app.services.logs import parse
from app.services.investigations import ingest, investigate, detail, find


@pytest.mark.parametrize("bad", ["1.2.3.4.5", "999.0.0.1", "a1.2.3.4", "127.0.0.1/24", "10.0.0.25foo"])
def test_malformed_ip_not_truncated(bad):
    assert extract_target_ip("Review " + bad) is None


def test_no_demo_evidence_for_unknown_target():
    result = investigate(None, "192.0.2.9", "review", "alice")
    assert result["risk_score"] is None and not result["evidence"]
    assert not result["requires_approval"]
    assert result["session_id"] != investigate(None, "192.0.2.9", "review", "alice")["session_id"]


def test_session_persistence_and_mismatch(monkeypatch):
    monkeypatch.setenv("CYBERFORGE_SAMPLE", "1")
    assert "INC-1024" in ingest("alice")["incidents"]
    assert ingest("alice")["incidents"] == []
    current = investigate("INC-1024", None, "review", "alice")
    assert current["risk_level"] == "CRITICAL"
    assert current["counts"]["login_success"] == 3
    assert current["counts"]["network_alert"] == 2
    assert current["revision"] == 2
    with transaction() as db:
        assert detail(db, find(db, "INC-1024")) == current
    with pytest.raises(HTTPException):
        investigate("INC-1024", "192.0.2.2", "review", "alice")


def login(minute, outcome="Failed", host="www", user="sam", ip="192.0.2.9"):
    return parse(f"2026-03-10T10:{minute:02d}:00Z {host} sshd: {outcome} password for {user} from {ip}")


def test_order_window_and_host_isolation():
    events = [login(0, "Accepted")] + [login(i) for i in range(1, 6)]
    events += [login(6, "Accepted", host="another"), login(7, "Accepted", user="other"),
               login(8, "Accepted", ip="192.0.2.10"), login(19, "Accepted")]
    report = assess(events, "192.0.2.9", "www")
    assert report["requires_approval"]
    assert report["risk_score"]["score"] == 20
    assert report["counts"]["login_success"] == 3
    assert not assess([login(i * 12) for i in range(5)], "192.0.2.9", "www")["requires_approval"]


def test_matching_account_and_sudo():
    events = [login(i) for i in range(5)] + [login(6, "Accepted")]
    events += [parse(f"2026-03-10T10:07:00Z www sudo: {user} : user NOT in sudoers") for user in ("sam", "other")]
    report = assess(events, "192.0.2.9", "www")
    assert report["counts"]["sudo_alert"] == 1
    assert report["risk_score"]["score"] == 75


@pytest.mark.parametrize("response", [None, {}, {"choices":[]}, {"choices":[{"message":{"content":123}}]}])
def test_provider_failure_falls_back(monkeypatch, response):
    monkeypatch.setenv("CYBERFORGE_AI_URL", "https://example.invalid/chat")
    monkeypatch.setenv("CYBERFORGE_AI_MODEL", "test")
    call = Mock(return_value=httpx.Response(200, json=response, request=httpx.Request("POST","https://example.invalid")))
    if response is None:
        call.side_effect = httpx.TimeoutException("private details")
    monkeypatch.setattr(httpx, "post", call)
    report = assess([login(i) for i in range(5)], "192.0.2.9", "www")
    assert provider.commentary(report) is None
    assert report["requires_approval"]
    assert "192.0.2.9" not in str(call.call_args.kwargs["json"])
