"""Native service regressions for log search, activity, numeric checks and evidence."""
import pytest

from app import db
from app.services.logs import collect, parse, search

LINE = "2026-01-02T03:04:05Z web sshd[42]: Failed password for invalid user ann from 192.0.2.1 port 22"


@pytest.mark.parametrize("text,kind,user,ip", [
    (LINE, "login_failed", "ann", "192.0.2.1"),
    (LINE.replace("Failed password", "Accepted publickey").replace("192.0.2.1","2001:db8::1"),
     "login_success", "ann", "2001:db8::1"),
    ("Aug  2 10:00:00 web sudo: ann : USER=root ; COMMAND=/bin/bash", "sudo_alert", "ann", None),
    ("Aug  2 10:00:00 web sudo: ann : USER=root ; COMMAND=/bin/id", "sudo", "ann", None),
    ("Aug  2 10:00:00 web sudo: ann : user NOT in sudoers", "sudo_alert", "ann", None),
    ("Aug  2 10:00:00 web kernel: IN=eth0 OUT= SRC=192.0.2.1 DST=10.0.0.1 DPT=4444",
     "network_alert", None, "192.0.2.1"),
    ('Aug  2 10:00:00 web auditd: user=ann exe="/tmp/payload"', "process_alert", "ann", None),
])
def test_parse(text, kind, user, ip):
    event = parse(text)
    assert (event["event_type"], event["username"], event["source_ip"]) == (kind, user, ip)
    assert event["timestamp"].endswith("+00:00")
    assert "COMMAND=" not in str(event)


@pytest.mark.parametrize("line", ["", "garbage", LINE.replace("192", "999"),
                                  LINE.replace("192.0.2.1", "192.0.2.1.2"),
                                  "Aug 24 10:00:00 web kernel: SRC=192.0.2.1 DPT=65536"])
def test_malformed_evidence(line):
    assert parse(line) is None


def test_incremental_search_rotation_and_missing(tmp_path, monkeypatch):
    path = tmp_path / "secure"
    monkeypatch.setenv("CYBERFORGE_LOG_PATHS", f"{path},{tmp_path / 'missing'}")
    path.write_bytes((LINE + "\n" + LINE[:20]).encode())
    with db.transaction(True) as cx:
        first, missing = collect(cx)
        assert first["added"] == 1 and missing["state"] == "missing"
    with db.transaction(True) as cx:
        assert collect(cx)[0]["added"] == 0
        path.write_bytes((LINE + "\n" + LINE.replace("Failed", "Accepted") + "\n").encode())
        assert collect(cx)[0]["added"] == 1
        path.rename(tmp_path / "old")
        path.write_text(LINE + "\n")
        assert collect(cx)[0]["added"] == 0
        path.write_text(LINE.replace("ann", "bob") + "\n")
        assert collect(cx)[0]["added"] == 1
        assert len(search(cx, "ANN")) == 2
        assert len(search(cx, "192.0.2.1")) == 3
        assert search(cx, ".*") == []


def test_sample_activity(monkeypatch):
    monkeypatch.setenv("CYBERFORGE_SAMPLE", "1")
    with db.transaction(True) as cx:
        collect(cx)
        assert len(search(cx, "login_failed")) == 45
        assert len(search(cx, "login_success")) == 3
        assert len(search(cx, "process_alert")) == 2
        assert len(search(cx, "network_alert")) == 2
        assert collect(cx)[0]["added"] == 0
