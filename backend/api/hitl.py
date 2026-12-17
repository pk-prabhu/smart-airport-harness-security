"""Human-in-the-Loop (HITL) API router: pending queue, approve, reject, escalate."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user
from backend.models.orm import HarnessDecision, User
from backend.schemas.pipeline import HITLDecisionRequest
from hitl.approval_manager import ApprovalManager, HITLDecisionError
from hitl.review_manager import ReviewManager

router = APIRouter(prefix="/api/hitl", tags=["Human-in-the-Loop"])


@router.get("/pending")
def get_pending_reviews(
    status_filter: Optional[str] = Query(default="PENDING"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve pending or historical HITL review items with full ML, Risk, and Harness context."""
    items = ReviewManager.list_reviews(
        db,
        status_filter=None if status_filter and status_filter.upper() == "ALL" else status_filter,
        limit=limit,
    )
    return {"count": len(items), "reviews": items}


def _handle_hitl_decision(
    db: Session,
    incident_id: str,
    current_user: User,
    action: str,
    payload: HITLDecisionRequest,
):
    try:
        res = ApprovalManager.decide(
            db,
            incident_id=incident_id,
            operator=current_user,
            action=action,
            reason=payload.reason,
            escalate_to_role=payload.escalate_to_role,
        )
        hd = db.query(HarnessDecision).filter(HarnessDecision.incident_id == incident_id).first()
        if hd and res["action_permitted"]:
            res["authorization_token"] = hd.authorization_token
        return res
    except HITLDecisionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/{incident_id}/approve")
def approve_incident(
    incident_id: str,
    payload: HITLDecisionRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Approve a held or pending incident (requires sufficient RBAC role)."""
    return _handle_hitl_decision(db, incident_id, current_user, "APPROVE", payload)


@router.post("/{incident_id}/reject")
def reject_incident(
    incident_id: str,
    payload: HITLDecisionRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Reject a proposed AI action; rejected actions are permanently blocked from execution."""
    return _handle_hitl_decision(db, incident_id, current_user, "REJECT", payload)


@router.post("/{incident_id}/escalate")
def escalate_incident(
    incident_id: str,
    payload: HITLDecisionRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Escalate an incident to a senior analyst or administrator while keeping it on hold."""
    return _handle_hitl_decision(db, incident_id, current_user, "ESCALATE", payload)
