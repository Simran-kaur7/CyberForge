from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.auth import analyst
from app.db import now, record, transaction
from app.api.approvals import Action
from app.services import investigations
from app.services.logs import address

router = APIRouter(prefix="/api", tags=["investigation"])


class InvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    query: str = Field(min_length=1, max_length=500)
    target_ip: str | None = None
    incident_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

    @field_validator("target_ip")
    @classmethod
    def valid_ip(cls, value):
        return address(value) if value is not None else None


class Overview(BaseModel):
    id: str
    session_id: str
    incident_id: str
    incident_type: str
    target_ip: str | None
    host: str | None
    status: str
    created_at: str
    updated_at: str
    revision: int
    risk_score: dict | None
    risk_level: str
    approval_state: Action | None


class Investigation(Overview):
    source_ip: str | None
    findings: list[str]
    evidence: list[dict]
    summary: str
    ai_summary: str | None
    confidence: float | None
    requires_approval: bool
    recommended_action: str
    recommendation: str
    timeline: list[dict]
    actions: list[Action]
    counts: dict[str, int]


@router.post("/investigate")
def investigate(body: InvestigationRequest, actor=Depends(analyst)) -> Investigation:
    return investigations.investigate(body.incident_id, body.target_ip, body.query, actor)


@router.post("/logs/ingest")
def ingest(actor=Depends(analyst)) -> dict:
    return investigations.ingest(actor)


@router.post("/incidents/{incident_id}/resolve")
def resolve(incident_id: str, revision: int, actor=Depends(analyst)) -> Investigation:
    with transaction(True) as db:
        row = investigations.find(db, incident_id)
        if row is None:
            raise HTTPException(404, "Incident not found")
        if row["revision"] != revision or row["status"] != "active" or db.execute(
            "SELECT 1 FROM actions WHERE session_id=? AND status IN ('pending','approved','uncertain')",
            (row["id"],)
        ).fetchone():
            raise HTTPException(409, "Refresh and finish outstanding approvals before closing")
        db.execute("UPDATE incidents SET status='resolved',updated_at=? WHERE id=?", (now(),row["id"]))
        record(db, row["id"], "REVIEW", actor, "Review closed without firewall changes")
        return investigations.detail(db, investigations.find(db, incident_id))
