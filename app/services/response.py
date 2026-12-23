"""Only the transaction that won the pending decision may attempt a change."""
import json
import uuid

from fastapi import HTTPException

from app.db import now, record, transaction
from app.services import firewall


def lookup(db, sid, aid):
    row = db.execute("SELECT * FROM actions WHERE session_id=? AND action_id=?", (sid, aid)).fetchone()
    if row is None:
        raise HTTPException(404, "Unknown approval for this session")
    return dict(row)


def request(sid, action, revision, actor):
    with transaction(True) as db:
        session = db.execute("SELECT * FROM incidents WHERE id=?", (sid,)).fetchone()
        if not session:
            raise HTTPException(404, "Unknown session")
        if revision is not None and revision != session["revision"]:
            raise HTTPException(409, "Refresh the investigation before requesting approval")
        target = session["target_ip"]
        try:
            firewall.validate(target)
        except ValueError:
            raise HTTPException(422, "This target cannot be contained") from None
        mode = firewall.mode()
        report = json.loads(session["report"])
        if db.execute("""SELECT 1 FROM actions WHERE (session_id=? OR target_ip=?)
                       AND status IN ('pending','approved','uncertain')""", (sid, target)).fetchone():
            raise HTTPException(409, "A request is already outstanding")
        rule = db.execute("SELECT * FROM rules WHERE mode=? AND target_ip=?", (mode, target)).fetchone()
        aid = uuid.uuid4().hex
        if action == "BLOCK":
            if (rule or not report["requires_approval"] or session["status"] != "active"
                    or (mode == "iptables" and any(e["source"] == "sample" for e in report["evidence"]))):
                raise HTTPException(409, "Block is unavailable for this investigation")
            tag = aid
        elif action == "UNBLOCK" and rule and rule["session_id"] == sid:
            tag = rule["rule_id"]
        else:
            raise HTTPException(409, "No matching rule owned by this investigation")
        db.execute("""INSERT INTO actions(action_id,session_id,action,target_ip,mode,rule_id,
                   revision,status,requested_by,requested_at) VALUES(?,?,?,?,?,?,?,'pending',?,?)""",
                   (aid, sid, action, target, mode, tag, session["revision"], actor, now()))
        record(db, sid, "APPROVE", actor, f"Requested {action} {target} ({mode})", aid)
        return lookup(db, sid, aid)


def decide(sid, aid, approve, actor):
    with transaction(True) as db:
        a = lookup(db, sid, aid)
        if a["status"] != "pending":
            raise HTTPException(409, "Request is no longer pending")
        if approve and a["mode"] != firewall.mode():
            raise HTTPException(409, "Firewall mode changed. Reject and request again.")
        state = "approved" if approve else "rejected"
        at = now()
        db.execute("UPDATE actions SET status=?,analyst=?,decided_at=? WHERE action_id=?",
                   (state, actor, at, aid))
        record(db, sid, "APPROVE", actor, state, aid)
        if not approve:
            db.execute("UPDATE actions SET result='No change requested',finished_at=? WHERE action_id=?", (at, aid))
            db.execute("UPDATE incidents SET status='resolved',updated_at=? WHERE id=?", (at, sid))
            return lookup(db, sid, aid)
    # Approval was durably committed. A crash from here on requires read-only verification.
    return finish(sid, aid, actor, execute=True)


def finish(sid, aid, actor, *, execute=False):
    with transaction(True) as db:
        a = lookup(db, sid, aid)
        if a["status"] not in ({"approved"} if execute else {"approved", "uncertain"}):
            raise HTTPException(409, "Action cannot be verified again")
        block = a["action"] == "BLOCK"
        attempted = False
        try:
            adapter = firewall.adapter(db, a)
            present = adapter.present()
            if execute and present != block:
                attempted = True
                adapter.change(block)
                present = adapter.present()
            if present == block:
                state, result = "completed", "Rule presence verified" if block else "Rule removal verified"
            else:
                state, result = "failed", "Requested rule state was not observed"
        except (firewall.Unavailable, ValueError):
            if attempted or not execute:
                state, result = "uncertain", "Outcome unknown. Verify before another request."
            else:
                state, result = "failed", "Firewall unavailable before execution"
        at = now()
        if state == "completed":
            if block:
                db.execute("INSERT INTO rules VALUES(?,?,?,?)", (a["mode"], a["target_ip"], a["rule_id"], sid))
            else:
                db.execute("DELETE FROM rules WHERE mode=? AND target_ip=? AND rule_id=?",
                           (a["mode"], a["target_ip"], a["rule_id"]))
            db.execute("UPDATE incidents SET status='resolved',updated_at=? WHERE id=?", (at, sid))
        db.execute("UPDATE actions SET status=?,result=?,finished_at=? WHERE action_id=?",
                   (state, result, None if state == "uncertain" else at, aid))
        record(db, sid, "CONTAIN", actor, f"{a['action']} · {state} · {result}", aid)
        return lookup(db, sid, aid)
