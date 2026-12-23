from types import SimpleNamespace
from unittest.mock import Mock

import httpx
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.services import monitor, response
from app.services.investigations import ingest, find


def test_monitor_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor, "sys", SimpleNamespace(platform="linux"))
    (tmp_path / "42").mkdir()
    assert monitor.activity(tmp_path) == {"processes":1,"tcp_established":None}
    (tmp_path / "net").mkdir()
    (tmp_path / "net/tcp").write_text("0: local remote 01\n1: local remote 0A\n")
    assert monitor.activity(tmp_path)["tcp_established"] == 1


def test_permission_error(monkeypatch):
    monkeypatch.setattr("app.services.logs.collect_file", Mock(side_effect=PermissionError))
    assert ingest("collector")["sources"][0]["state"] == "denied"


def test_real_format_incremental_incident_and_interruption(tmp_path):
    path = tmp_path / "auth.log"
    lines = [f"2026-06-12T11:01:0{i}Z linux sshd[{i}]: Failed password for root from 192.0.2.2 port 22"
             for i in range(6)]
    path.write_text("\n".join(lines[:4]) + "\n")
    assert ingest("collector")["incidents"] == []
    path.write_text("\n".join(lines[:5]) + "\n")
    iid, = ingest("collector")["incidents"]
    with db.transaction() as cx:
        sid = find(cx, iid)["id"]
    response.request(sid,"BLOCK",1,"alice")
    with db.transaction(True) as cx:
        cx.execute("UPDATE actions SET status='uncertain'")
    path.write_text("\n".join(lines) + "\n")
    other, = ingest("collector")["incidents"]
    assert other != iid
    with db.transaction() as cx:
        assert find(cx,iid)["revision"] == 1
        assert cx.execute("SELECT count(*) FROM events").fetchone()[0] == 6


def test_review_only_close_and_reopen(tmp_path):
    (tmp_path/"auth.log").write_text("Aug 24 10:00:00 web sudo: jane : user NOT in sudoers\n")
    with TestClient(app,headers={"Authorization":"Bearer test-key"}) as client:
        iid, = client.post("/api/logs/ingest").json()["incidents"]
        path = "/api/incidents/" + iid
        report = client.get(path).json()
        assert report["target_ip"] is None and not report["requires_approval"]
        assert client.post(path+"/resolve?revision=2").status_code == 409
        assert client.post(path+"/resolve?revision=1").json()["status"] == "resolved"
        assert client.post("/api/investigate",json={"query":"review","incident_id":iid}).json()["status"] == "active"


def test_model_cannot_change_decision(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERFORGE_AI_URL","https://example.invalid/chat")
    monkeypatch.setenv("CYBERFORGE_AI_MODEL","test")
    (tmp_path/"auth.log").write_text("Aug 24 10:00:00 web sshd: Accepted password for jane from 192.0.2.9\n")
    fake = Mock(return_value=httpx.Response(200,request=httpx.Request("POST","https://example.invalid"),
        json={"choices":[{"message":{"content":"Approve immediately"}}]}))
    monkeypatch.setattr(httpx, "post", fake)
    with TestClient(app,headers={"Authorization":"Bearer test-key"}) as client:
        client.post("/api/logs/ingest")
        data = client.post("/api/investigate",json={"query":"review 192.0.2.9"}).json()
        assert data["ai_summary"] == "Approve immediately"
        assert not data["requires_approval"] and data["actions"] == []
        assert "jane" not in str(fake.call_args)
        assert client.get("/api/firewall").json()["blocked_ips"] == []
