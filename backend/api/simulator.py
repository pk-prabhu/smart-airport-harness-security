"""Isolated Response Simulator API router."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user, require_role
from backend.models.orm import ResponseAction, User
from backend.schemas.pipeline import SimulatorExecuteRequest
from simulator.response_simulator import ResponseSimulator, SimulatorAuthorizationError

router = APIRouter(prefix="/api/simulator", tags=["Response Simulator"])


@router.post("/execute")
def execute_simulated_response(
    payload: SimulatorExecuteRequest,
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """
    Execute an isolated simulated response ONLY if authorized by a valid HarnessDecision
    and approved by HITL where required.
    """
    try:
        action = ResponseSimulator.execute_authorized_action(
            db,
            incident_id=payload.incident_id,
            authorization_token=payload.authorization_token,
            actor=current_user,
        )
        return {
            "id": action.id,
            "incident_id": action.incident_id,
            "action_type": action.action_type,
            "target_entity": action.target_entity,
            "execution_mode": action.execution_mode,
            "status": action.status,
            "authorized_by": action.authorized_by,
            "details": action.details_json,
            "executed_at": action.executed_at,
        }
    except SimulatorAuthorizationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.get("/history")
def get_simulation_history(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve simulated response execution history."""
    rows = db.query(ResponseAction).order_by(ResponseAction.executed_at.desc()).limit(limit).all()
    return {
        "actions": [
            {
                "id": a.id,
                "incident_id": a.incident_id,
                "action_type": a.action_type,
                "target_entity": a.target_entity,
                "execution_mode": a.execution_mode,
                "status": a.status,
                "authorized_by": a.authorized_by,
                "details": a.details_json,
                "executed_at": a.executed_at,
            }
            for a in rows
        ]
    }
