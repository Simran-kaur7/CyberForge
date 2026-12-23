"""Exact, tagged INPUT rules. No shell, user-provided flags or privilege escalation."""
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path


class Unavailable(RuntimeError):
    pass


def mode():
    return "iptables" if os.getenv("CYBERFORGE_REAL_FIREWALL") == "1" else "simulation"


def validate(target):
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Invalid target") from None
    if (str(ip) != target or "%" in target or ip.is_loopback or ip.is_unspecified or
            ip.is_multicast or ip.is_link_local or target == "255.255.255.255" or
            getattr(ip, "ipv4_mapped", None)):
        raise ValueError("Unsafe target")
    return ip


class Simulation:
    def __init__(self, db, target, tag):
        self.db, self.target, self.tag = db, target, tag

    def present(self):
        return bool(self.db.execute("SELECT 1 FROM simulation WHERE target_ip=? AND rule_id=?",
                                    (self.target, self.tag)).fetchone())

    def change(self, block):
        if block:
            self.db.execute("INSERT INTO simulation VALUES(?,?)", (self.target, self.tag))
        else:
            self.db.execute("DELETE FROM simulation WHERE target_ip=? AND rule_id=?", (self.target, self.tag))


class Iptables:
    def __init__(self, db, target, tag):
        ip = validate(target)
        self.binary = "/usr/sbin/iptables" if ip.version == 4 else "/usr/sbin/ip6tables"
        if (mode() != "iptables" or sys.platform != "linux" or os.getenv("CYBERFORGE_SAMPLE") == "1"
                or not Path(self.binary).is_file() or not re.fullmatch("[a-f0-9]{32}", tag)):
            raise Unavailable
        self.rule = ["-s", target, "-m", "comment", "--comment", "cyberforge-" + tag, "-j", "DROP"]

    def run(self, *args):
        try:
            return subprocess.run([self.binary, "-w", "2", *args], timeout=5,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, check=False,
                                  env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).returncode
        except (OSError, subprocess.TimeoutExpired):
            raise Unavailable from None

    def present(self):
        if self.run("-S", "INPUT") != 0:
            raise Unavailable
        code = self.run("-C", "INPUT", *self.rule)
        if code not in (0, 1):
            raise Unavailable
        return code == 0

    def change(self, block):
        if self.run("-I" if block else "-D", "INPUT", *self.rule) != 0:
            raise Unavailable


def adapter(db, action):
    validate(action["target_ip"])
    if mode() != action["mode"]:
        raise Unavailable
    factory = Iptables if mode() == "iptables" else Simulation
    return factory(db, action["target_ip"], action["rule_id"])
