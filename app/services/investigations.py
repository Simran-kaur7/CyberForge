"""Session revisions, automatic detection and durable investigation timelines."""
import json
import os
import uuid
from datetime import datetime, timedelta

from fastapi import HTTPException

from agent import provider
from agent.agent import assess, extract_target_ip
from app.db import now, record, transaction
from app.services.logs import FIELDS, collect

SPAN = timedelta(minutes=30)


def find(db, iid):
    return db.execute("SELECT * FROM incidents WHERE incident_id=?", (iid,)).fetchone()


def detail(db, row):
    if row is None:
        raise HTTPException(404, "Incident not found")
    result = dict(row)
    result.update(json.loads(result.pop("report")))
    result["session_id"] = row["id"]
    result["actions"] = [dict(a) for a in db.execute(
        "SELECT * FROM actions WHERE session_id=? ORDER BY rowid", (row["id"],))]
    result["approval_state"] = result["actions"][-1] if result["actions"] else None
    result["timeline"] = [dict(h) for h in db.execute(
        "SELECT at,stage,actor,message,action_id FROM history WHERE session_id=? ORDER BY id", (row["id"],))]
    return result


def persist(db, iid, report, actor, previous):
    sid = previous["id"] if previous else uuid.uuid4().hex
    at = now()
    revision = 1
    if previous:
        revision = previous["revision"] + 1
        if db.execute("SELECT 1 FROM actions WHERE session_id=? AND status IN ('approved','uncertain')",
                      (sid,)).fetchone():
            raise HTTPException(409, "Reconcile the outstanding action first")
        for action in db.execute("SELECT action_id FROM actions WHERE session_id=? AND status='pending'", (sid,)):
            db.execute("UPDATE actions SET status='superseded',finished_at=? WHERE action_id=?", (at, action[0]))
            record(db, sid, "APPROVE", actor, "Request superseded by new evidence review", action[0])
    snapshot = json.dumps(report)
    db.execute("""INSERT INTO incidents VALUES(?,?,?,?,'active',?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at, revision=excluded.revision,
        status='active',host=excluded.host,report=excluded.report""",
        (sid, iid, report["target_ip"], report["host"], at, at, revision, snapshot))
    record(db, sid, "INVESTIGATE", actor, f"Revision {revision} · {len(report['evidence'])} events")
    record(db, sid, "CORRELATE", actor, report["incident_type"])
    record(db, sid, "ASSESS", actor, report["risk_level"] + " · " + report["recommendation"], snapshot=snapshot)


def events_for(db, host, start, end):
    return [dict(e) for e in db.execute(f"""SELECT {FIELDS} FROM events WHERE host=?
         AND timestamp BETWEEN ? AND ? ORDER BY timestamp,id""", (host, start.isoformat(), end.isoformat()))]


def ingest(actor):
    with transaction(True) as db:
        last = db.execute("SELECT coalesce(max(id),0) FROM events").fetchone()[0]
        sources = collect(db)
        changed = []
        # Include previous observations at the edge of each new batch.
        for host, first, final in db.execute(
                "SELECT host,min(timestamp),max(timestamp) FROM events WHERE id>? GROUP BY host", (last,)):
            events = events_for(db, host, datetime.fromisoformat(first) - SPAN,
                                datetime.fromisoformat(final) + SPAN)
            groups = {}
            for event in events:
                key = event["source_ip"]
                groups.setdefault(key, []).append(event)
            for target, peers in groups.items():
                start = 0
                while start < len(peers):
                    end = datetime.fromisoformat(peers[start]["timestamp"]) + SPAN
                    stop = start + 1
                    while stop < len(peers) and peers[stop]["timestamp"] <= end.isoformat():
                        stop += 1
                    batch = peers[start:stop]
                    start = stop
                    if target and sum(e["event_type"] == "login_failed" for e in batch) < 5 and not any(
                            e["event_type"] == "network_alert" for e in batch):
                        continue
                    related = batch
                    if target:
                        related = [e for e in events if batch[0]["timestamp"] <= e["timestamp"] <= end.isoformat()
                                   and (e["source_ip"] in {target, None} or e["event_type"] == "login_success")]
                    report = assess(related, target, host)
                    if not report["findings"] or not any(e["id"] > last for e in report["evidence"]):
                        continue
                    iid = f"INC-{batch[0]['id']:06d}"
                    if os.getenv("CYBERFORGE_SAMPLE") == "1" and target == "10.0.0.25":
                        iid = "INC-1024"
                    old = find(db, iid)
                    if old and (old["target_ip"] != target or old["host"] != host):
                        raise HTTPException(409, "Automatic incident ID conflict")
                    if old and db.execute("""SELECT 1 FROM actions WHERE session_id=?
                            AND status IN ('approved','uncertain')""", (old["id"],)).fetchone():
                        # Preserve the immutable decision context while continuing collection.
                        iid = "INC-" + uuid.uuid4().hex[:12]
                        old = None
                    persist(db, iid, report, actor, old)
                    changed.append(iid)
        record(db, None, "INGEST", actor, f"{sum(s['added'] for s in sources)} events added")
        return {"sources": sources, "incidents": changed}


def investigate(iid, target, query, actor):
    iid = iid or "INV-" + uuid.uuid4().hex[:12]
    with transaction() as db:
        previous = find(db, iid)
        target = target or extract_target_ip(query)
        if previous:
            if target and target != previous["target_ip"]:
                raise HTTPException(409, "Target differs from the saved incident")
            target = previous["target_ip"]
            host = previous["host"]
            old_events = json.loads(previous["report"])["evidence"]
        else:
            host, old_events = None, []
            if iid.startswith("INC-") and iid[4:].isdigit():
                raise HTTPException(422, "Numeric incident IDs are assigned during ingestion")
        if not target and not previous:
            raise HTTPException(422, "Supply a target IP or existing incident")
        if old_events:
            end = datetime.fromisoformat(old_events[0]["timestamp"]) + SPAN
        else:
            latest = db.execute("SELECT host,timestamp FROM events WHERE source_ip=? ORDER BY timestamp DESC LIMIT 1",
                                (target,)).fetchone()
            host = latest["host"] if latest else None
            end = datetime.fromisoformat(latest["timestamp"] if latest else now())
        events = events_for(db, host, end - SPAN, end)
        revision = previous["revision"] if previous else None
    report = assess(events, target, host)
    report["ai_summary"] = provider.commentary(report)
    with transaction(True) as db:
        current = find(db, iid)
        if (current["revision"] if current else None) != revision or (
                previous and previous["updated_at"] != current["updated_at"]):
            raise HTTPException(409, "Incident changed during review. Refresh first.")
        persist(db, iid, report, actor, current)
        return detail(db, find(db, iid))
