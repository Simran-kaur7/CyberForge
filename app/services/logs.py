"""Parse supported records into safe fields. Never save raw command lines or passwords."""
import hashlib
import ipaddress
import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.db import now

DEFAULT_PATHS = "/var/log/auth.log,/var/log/syslog,/var/log/kern.log"
SAMPLES = Path(__file__).resolve().parents[2] / "samples"
HEADER = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\S+)\s+([\w.-]+)\s+([\w./-]+)(?:\[\d+\])?:\s*(.*)$")
SSH = re.compile(r"(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?|none) for (?:invalid user )?([\w.@$-]+) from (\S+)")
USER = re.compile(r"\b(?:user|acct|auid|uid)=\"?([\w.@$-]+)")
SUSPICIOUS = re.compile(r"suspicious\.py|(?:^|[ /])(?:tmp|dev/shm|var/tmp)/[\w.-]+|/dev/tcp/|\bxmrig\b", re.I)
FIELDS = "id,timestamp,host,source_ip,username,event_type,severity,detail,source"


def address(raw):
    if not raw or "%" in raw:
        raise ValueError("Invalid address")
    ip = ipaddress.ip_address(raw)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def timestamp(value, reference=None):
    reference = reference or datetime.now().astimezone()
    if value[0].isalpha():
        dt = datetime.strptime(f"{reference.year} {value}", "%Y %b %d %H:%M:%S")
        if dt > reference.replace(tzinfo=None) + timedelta(days=1):
            dt = dt.replace(year=dt.year - 1)
    else:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc).isoformat()


def parse(line, reference=None):
    match = HEADER.match(line.strip())
    if not match:
        return None
    date, host, program, msg = match.groups()
    ip = user = None
    try:
        at = timestamp(date, reference)
        ssh = SSH.match(msg)
        if program in {"sshd", "sshd-session"} and ssh:
            outcome, user, raw_ip = ssh.groups()
            ip = address(raw_ip)
            failed = outcome == "Failed"
            kind = "login_failed" if failed else "login_success"
            severity, detail = ("medium" if failed else "info"), "SSH authentication"
        elif program == "sudo":
            actor = re.match(r"([\w.@$-]+)\s*:", msg) or USER.search(msg)
            user = actor[1] if actor else None
            denied = re.search(r"not in sudoers|authentication failure|incorrect password|not allowed|command not allowed", msg, re.I)
            unusual = re.search(r"USER=root\b.*COMMAND=(?:/\S*/)?(?:bash|sh|su|zsh)(?:\s|$)", msg)
            if denied or unusual:
                kind, severity = "sudo_alert", "high"
                detail = "Sudo denied" if denied else "Privileged shell requested"
            elif "COMMAND=" in msg or "session opened" in msg:
                kind, severity, detail = "sudo", "info", "Sudo activity"
            else:
                return None
        elif program in {"kernel", "connection", "firewall", "ufw"} and re.search(r"\bsrc=", msg, re.I):
            fields = {k.lower(): v for k, v in re.findall(r"(\w+)=(\S+)", msg)}
            port = int(fields.get("dpt", fields.get("port", 0)))
            if not 0 <= port <= 65535:
                return None
            outbound = program == "connection" or bool(fields.get("out") and not fields.get("in"))
            ip = address(fields.get("dst" if outbound else "src"))
            kind, severity = ("network_alert", "high") if port == 4444 else ("network", "info")
            detail = ("Outbound" if outbound else "Inbound") + f" network event, destination port {port or 'unknown'}"
        elif program in {"audit", "auditd", "kernel", "process", "systemd"} and SUSPICIOUS.search(msg):
            actor = USER.search(msg)
            user = actor[1] if actor else None
            kind, severity, detail = "process_alert", "high", "Suspicious process indicator"
        else:
            return None
    except (ValueError, OverflowError, OSError):
        return None
    return dict(timestamp=at, host=host, source_ip=ip, username=user,
                event_type=kind, severity=severity, detail=detail)


def save(db, line, source, reference=None):
    event = parse(line, reference)
    if event:
        fingerprint = hashlib.sha256((event["timestamp"] + line.strip()).encode()).hexdigest()
        cursor = db.execute("""INSERT OR IGNORE INTO events
            (fingerprint,timestamp,host,source_ip,username,event_type,severity,detail,source)
            VALUES(:fingerprint,:timestamp,:host,:source_ip,:username,:event_type,:severity,:detail,:source)""",
            dict(event, fingerprint=fingerprint, source=source))
        return cursor.rowcount
    return 0


def anchor(stream, pos):
    stream.seek(max(0, pos - 128))
    return hashlib.sha256(stream.read(min(128, pos))).hexdigest()


def collect_file(db, path, name):
    if not stat.S_ISREG(path.stat().st_mode):
        return "unsupported", 0
    cursor = db.execute("SELECT * FROM cursors WHERE path=?", (str(path),)).fetchone()
    added = 0
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        identity = f"{info.st_dev}:{info.st_ino}"
        pos = 0
        if cursor and identity == cursor["identity"] and info.st_size >= cursor["position"]:
            if anchor(stream, cursor["position"]) == cursor["anchor"]:
                pos = cursor["position"]
        stream.seek(pos)
        for _ in range(5000):
            line = stream.readline(65537)
            if not line:
                break
            oversized = len(line) > 65536
            while oversized and line and not line.endswith(b"\n"):
                line = stream.readline(65537)
            if not line.endswith(b"\n"):
                break  # The writer may still be appending this record.
            pos = stream.tell()
            if not oversized:
                added += save(db, line.decode(errors="replace"), name)
        db.execute("INSERT OR REPLACE INTO cursors VALUES(?,?,?,?)",
                   (str(path), identity, pos, anchor(stream, pos)))
        return ("more" if pos < info.st_size else "ok"), added


def sample_events(db):
    reference = datetime(2026, 8, 25)
    lines = (SAMPLES / "auth.log").read_text().splitlines()
    for proc in json.loads((SAMPLES / "processes.json").read_text()):
        lines.append(f"{proc['started']} cyberforge process: user={proc['user']} {proc['command']}")
    for line in (SAMPLES / "network.log").read_text().splitlines():
        lines.append(line.replace(" connection ", " cyberforge connection: "))
    return sum(save(db, line, "sample", reference) for line in lines)


def collect(db):
    sample = os.getenv("CYBERFORGE_SAMPLE") == "1"
    paths = [Path(p.strip()) for p in os.getenv("CYBERFORGE_LOG_PATHS", DEFAULT_PATHS).split(",") if p.strip()]
    db.execute("DELETE FROM sources")
    for i, path in enumerate([SAMPLES] if sample else paths):
        name = "sample" if sample else f"{i+1} {path.name}"
        try:
            state, added = ("ok", sample_events(db)) if sample else collect_file(db, path, name)
        except FileNotFoundError:
            state, added = "missing", 0
        except PermissionError:
            state, added = "denied", 0
        except (OSError, ValueError):
            state, added = "unavailable", 0
        db.execute("INSERT INTO sources VALUES(?,?,?,?)", (name, state, now(), added))
    return [dict(r) for r in db.execute("SELECT * FROM sources")]


def search(db, query="", limit=100):
    return [dict(row) for row in db.execute(f"""SELECT {FIELDS} FROM events
        WHERE instr(lower(host||' '||coalesce(username,'')||' '||coalesce(source_ip,'')||' '||event_type||' '||detail),lower(?))
        ORDER BY timestamp DESC, id DESC LIMIT ?""", (query, limit))]
