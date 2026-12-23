import json

from fastapi import APIRouter, Depends, Query

from app.auth import analyst
from app.api.investigate import Investigation, Overview
from app.db import transaction
from app.services import firewall, investigations, logs
from app.services.monitor import activity

router = APIRouter(prefix="/api", tags=["incidents"], dependencies=[Depends(analyst)])


@router.get("/sessions")
@router.get("/incidents")
def get_sessions() -> list[Overview]:
    with transaction() as db:
        rows = db.execute("""SELECT id,id AS session_id,incident_id,target_ip,host,status,
            created_at,updated_at,revision,json_extract(report,'$.risk_score') AS risk_score,
            json_extract(report,'$.risk_level') AS risk_level,
            json_extract(report,'$.incident_type') AS incident_type FROM incidents ORDER BY updated_at DESC""")
        result = []
        for row in rows:
            item = dict(row)
            if item["risk_score"]:
                item["risk_score"] = json.loads(item["risk_score"])
            action = db.execute("SELECT * FROM actions WHERE session_id=? ORDER BY rowid DESC LIMIT 1",
                                (item["id"],)).fetchone()
            item["approval_state"] = dict(action) if action else None
            result.append(item)
        return result


@router.get("/incidents/{incident_id}")
@router.get("/incidents/{incident_id}/investigate")
def incident(incident_id: str) -> Investigation:
    with transaction() as db:
        return investigations.detail(db, investigations.find(db, incident_id))


@router.get("/incidents/{incident_id}/evidence")
def evidence(incident_id: str) -> list[dict]:
    return incident(incident_id)["evidence"]


@router.get("/incidents/{incident_id}/risk")
def risk(incident_id: str) -> dict | None:
    return incident(incident_id)["risk_score"]


@router.get("/incidents/{incident_id}/history")
def history(incident_id: str) -> list[dict]:
    with transaction() as db:
        return [dict(r) | {"snapshot": json.loads(r["snapshot"]) if r["snapshot"] else None}
                for r in db.execute("""SELECT h.* FROM history h JOIN incidents i ON h.session_id=i.id
                    WHERE i.incident_id=? ORDER BY h.id""", (incident_id,))]


@router.get("/events")
def events(q: str = Query("", max_length=128), limit: int = Query(100, ge=1, le=500)) -> list[dict]:
    with transaction() as db:
        return logs.search(db, q, limit)


@router.get("/monitor")
def monitor() -> dict:
    snapshot = activity()
    with transaction() as db:
        return {"activity": snapshot, "sources": [dict(row) for row in db.execute("SELECT * FROM sources")],
                "mode": firewall.mode(), "events": db.execute("SELECT count(*) FROM events").fetchone()[0]}


@router.get("/firewall")
def get_firewall_status() -> dict:
    with transaction() as db:
        rules = [dict(row) for row in db.execute("SELECT * FROM rules WHERE mode=?", (firewall.mode(),))]
        return {"mode": firewall.mode(), "rules": rules, "blocked_ips": [r["target_ip"] for r in rules]}
