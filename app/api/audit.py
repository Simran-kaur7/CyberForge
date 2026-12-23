from fastapi import APIRouter, Depends, Query

from app.auth import analyst
from app.db import transaction

router = APIRouter(prefix="/api", tags=["audit"])


@router.get("/audit")
def audit(actor=Depends(analyst), after: int = Query(0, ge=0)) -> list[dict]:
    with transaction() as db:
        return [dict(r) for r in db.execute("""SELECT id,session_id,at,stage,actor,message,action_id
                    FROM history WHERE id>? ORDER BY id LIMIT 500""", (after,))]
