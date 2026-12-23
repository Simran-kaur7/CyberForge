"""HTTP replacements for the original session, approval, audit and workflow checks."""
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import db
from app.services import firewall


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("CYBERFORGE_SAMPLE", "1")
    with TestClient(app, headers={"Authorization":"Bearer test-key"}) as client:
        yield client


@pytest.fixture
def session(client):
    assert client.post("/api/logs/ingest").is_success
    response = client.get("/api/incidents/INC-1024/investigate")
    assert response.is_success
    return {"session_id": response.json()["id"]}


def pending(client, session, action="BLOCK"):
    result = client.post("/api/approvals/request", json={**session,"action":action})
    assert result.json()["status"] == "pending"
    assert result.json()["decided_at"] is None
    return {**session, "action_id": result.json()["action_id"]}


@pytest.mark.parametrize("header,code", [("",401),("Token abc",401),("Bearer ",401),
                                        ("Bearer wrong",403),("Bearer  test-key  ",200)])
def test_auth(client, header, code):
    assert client.get("/api/approvals/pending", headers={"authorization":header}).status_code == code


def test_no_bypass(client, monkeypatch):
    monkeypatch.delenv("CYBERFORGE_API_KEY")
    assert client.get("/api/sessions").status_code == 503
    assert client.get("/health").is_success


def test_dashboard_session(client):
    assert client.get("/").is_success and client.get("/incident.html").is_success
    login = client.post("/api/login")
    assert login.json()["analyst"] == "analyst"
    assert "HttpOnly" in login.headers["set-cookie"]
    client.headers.clear()
    assert client.get("/api/events").status_code == 401
    client.headers.update({"X-CyberForge":"dashboard"})
    assert client.get("/api/monitor").is_success
    assert client.post("/api/logout").is_success
    assert client.get("/api/events").status_code == 401


def test_end_to_end_approve_restart_and_rollback(client, session):
    decision = pending(client, session)
    assert client.post("/api/approvals/request", json=session).status_code == 409
    assert client.get("/api/firewall").json()["blocked_ips"] == []
    assert client.post("/api/approvals/approve", json={**decision, "analyst":"forged"}).status_code == 422
    assert client.post("/api/approvals/approve", json={**decision, "session_id":"a"*32}).status_code == 404
    result = client.post("/api/approvals/approve", json=decision).json()
    assert result["analyst"] == "analyst" and result["decided_at"] and result["status"] == "completed"
    db.initialize()
    assert client.post("/api/approvals/approve", json=decision).status_code == 409
    assert client.post("/api/approvals/reject", json=decision).status_code == 409
    assert client.get("/api/firewall").json()["blocked_ips"] == ["10.0.0.25"]
    rows = client.get("/api/sessions").json()
    assert next(r for r in rows if r["id"] == session["session_id"])["status"] == "resolved"
    rollback = pending(client, session, "UNBLOCK")
    assert client.get("/api/firewall").json()["blocked_ips"]
    assert client.post("/api/approvals/approve", json=rollback).json()["status"] == "completed"
    assert client.get("/api/firewall").json()["blocked_ips"] == []
    assert client.post("/api/approvals/request", json={**session,"action":"UNBLOCK"}).status_code == 409
    stages = [r["stage"] for r in client.get("/api/incidents/INC-1024/history").json()]
    assert stages == ["INVESTIGATE","CORRELATE","ASSESS","APPROVE","APPROVE","CONTAIN",
                      "APPROVE","APPROVE","CONTAIN"]
    assert client.get("/api/audit").json()[-1]["actor"] == "analyst"


def test_reject_reopen_reuse_supersede(client, session):
    decision = pending(client, session)
    assert client.post("/api/approvals/reject", json=decision).json()["status"] == "rejected"
    assert client.post("/api/approvals/approve", json=decision).status_code == 409
    assert not client.get("/api/firewall").json()["blocked_ips"]
    body = {"incident_id":"INC-1024","query":"reinvestigate"}
    report = client.post("/api/investigate", json=body).json()
    assert report["session_id"] == session["session_id"] and report["status"] == "active"
    stale = pending(client, session)
    assert client.post("/api/investigate", json=body).json()["revision"] == 3
    assert client.post("/api/approvals/approve", json=stale).status_code == 409
    assert client.get("/api/approvals/pending").json() == []
    assert client.post("/api/approvals/request", json={**session,"revision":1}).status_code == 409


def test_unavailable_does_not_resolve(client, session, monkeypatch):
    decision = pending(client, session)
    def fail(self):
        raise firewall.Unavailable
    monkeypatch.setattr(firewall.Simulation, "present", fail)
    assert client.post("/api/approvals/approve", json=decision).json()["status"] == "failed"
    assert client.get("/api/incidents/INC-1024").json()["status"] == "active"


@pytest.mark.parametrize("body", [{"query":" "}, {"query":"a"*501}, {"query":"hi","target_ip":"1.2.3.4/24"},
                                  {"query":"hi","incident_id":"../bad"}, {"query":"hi","target_ip":"1;id"}])
def test_invalid_body(client, body):
    assert client.post("/api/investigate", json=body).status_code == 422


def test_unassessed_cannot_request(client):
    report = client.post("/api/investigate", json={"query":"review 192.0.2.1"}).json()
    assert report["risk_score"] is None
    assert client.post("/api/approvals/request", json={"session_id":report["id"]}).status_code == 409
    assert client.get("/api/incidents/missing").status_code == 404
