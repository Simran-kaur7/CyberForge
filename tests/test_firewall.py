from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.services import firewall


@pytest.mark.parametrize("target", ["127.0.0.1","::1","224.0.0.1","::","::ffff:127.0.0.1",
                                    "10.0.0.1;id","10.1.2.3/24","fe80::1%eth0","999.0.0.1",None])
def test_invalid_target(target):
    with pytest.raises(ValueError):
        firewall.validate(target)


def test_disabled_by_default():
    with pytest.raises(firewall.Unavailable):
        firewall.Iptables(None,"192.0.2.1","a"*32)


@pytest.mark.parametrize("ip", ["192.0.2.1", "2001:db8::1"])
def test_exact_tag_and_verification(monkeypatch, ip):
    run = Mock(side_effect=[SimpleNamespace(returncode=c) for c in [0,1,0,0,0,0,0,1,4]])
    monkeypatch.setattr(firewall.subprocess, "run", run)
    monkeypatch.setattr(firewall, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(firewall.Path, "is_file", lambda self: True)
    monkeypatch.setenv("CYBERFORGE_REAL_FIREWALL","1")
    adapter = firewall.Iptables(None, ip, "a"*32)
    assert not adapter.present()
    adapter.change(True)
    assert adapter.present()
    adapter.change(False)
    assert not adapter.present()
    with pytest.raises(firewall.Unavailable):
        adapter.present()
    commands = [c.args[0] for c in run.call_args_list]
    assert commands[2][3] == "-I" and commands[5][3] == "-D"
    assert commands[2][4:] == commands[4][4:] == commands[5][4:]
    assert "cyberforge-"+"a"*32 in commands[2] and ip in commands[2]
    assert all(not c.kwargs.get("shell") for c in run.call_args_list)
