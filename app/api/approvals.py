from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.auth import analyst
from app.db import transaction
from app.services import response

router = APIRouter(prefix="/api/approvals", tags=["approvals"])


class Session(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: str = Field(pattern=r"^[a-f0-9]{32}$")


class ApprovalRequest(Session):
    action: Literal["BLOCK", "UNBLOCK"] = "BLOCK"
    revision: int | None = Field(default=None, ge=1)


class DecisionRequest(Session):
    action_id: str = Field(pattern=r"^[a-f0-9]{32}$")


class Action(BaseModel):
    action_id: str
    session_id: str
    action: str
    target_ip: str
    mode: str
    revision: int
    status: str
    requested_by: str
    requested_at: str
    analyst: str | None
    decided_at: str | None
    finished_at: str | None
    result: str | None


@router.post("/request")
def request_containment_approval(body: ApprovalRequest, actor=Depends(analyst)) -> Action:
    return response.request(body.session_id, body.action, body.revision, actor)


@router.post("/approve")
def approve_containment(body: DecisionRequest, actor=Depends(analyst)) -> Action:
    return response.decide(body.session_id, body.action_id, True, actor)


@router.post("/reject")
def reject_containment(body: DecisionRequest, actor=Depends(analyst)) -> Action:
    return response.decide(body.session_id, body.action_id, False, actor)


@router.post("/verify")
def verify(body: DecisionRequest, actor=Depends(analyst)) -> Action:
    return response.finish(body.session_id, body.action_id, actor)


@router.get("/pending")
def pending(actor=Depends(analyst)) -> list[Action]:
    with transaction() as db:
        return [dict(row) for row in db.execute(
            "SELECT * FROM actions WHERE status IN ('pending','approved','uncertain')")]
