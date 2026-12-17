"""Harness Policy Engine API router: action evaluation, permission checks, decisions, and policy updates."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user, require_role
from backend.models.orm import HarnessDecision, PolicyVersion, User
from backend.schemas.pipeline import HarnessEvaluateRequest, PolicyUpdateRequest
from backend.services.audit_service import record_audit_event
from backend.services.pipeline_service import build_risk_and_harness_engines, get_active_policy
from harness.action_validator import ActionValidator

router = APIRouter(prefix="/api/harness", tags=["Risk-Adaptive Harness"])


@router.post("/evaluate")
def evaluate_action_endpoint(
    payload: HarnessEvaluateRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Dry-run evaluate a proposed AI action through the Risk + Harness Policy Engine."""
    policy = get_active_policy(db)
    risk_engine, harness_engine = build_risk_and_harness_engines(policy)

    risk = risk_engine.assess(
        predicted_class=payload.predicted_class,
        attack_category=payload.attack_category,
        confidence=payload.confidence,
        airport_zone=payload.airport_zone,
        proposed_action=payload.proposed_action,
    )
    decision = harness_engine.evaluate(
        risk=risk,
        proposed_action=payload.proposed_action,
        target_entity=payload.target_entity,
    )
    return {
        "policy_version": policy.version_tag,
        "risk_score": risk.risk_score,
        "risk_category": risk.risk_category,
        "authority_level": decision.authority_level,
        "decision": decision.decision,
        "action_permitted": decision.action_permitted,
        "requires_human_approval": decision.requires_human_approval,
        "required_role": decision.required_role,
        "incident_status": decision.incident_status,
        "rationale": decision.rationale,
        "validation_details": decision.validation_details,
    }


@router.get("/permissions")
def check_permissions_catalog(
    proposed_action: str,
    target_entity: str = "sim://Terminal_WiFi/10.0.0.5",
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Inspect action validity, permission policy, and current operator authorization."""
    policy = get_active_policy(db)
    _, harness_engine = build_risk_and_harness_engines(policy)
    is_valid, val_info = ActionValidator.validate(proposed_action, target_entity)
    auto_permitted, req_role, perm_info = harness_engine.permission_checker.check_action_policy(proposed_action)
    can_user_approve = harness_engine.permission_checker.user_can_authorize(current_user.role, req_role)
    return {
        "proposed_action": proposed_action,
        "is_safe_simulation_action": is_valid,
        "validation": val_info,
        "auto_permitted": auto_permitted,
        "required_role": req_role,
        "current_user_can_authorize": can_user_approve,
        "policy_details": perm_info,
    }


@router.get("/decisions")
def list_harness_decisions(
    limit: int = 100,
    authority_level: str | None = None,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve historical Harness authorization decisions."""
    q = db.query(HarnessDecision)
    if authority_level:
        q = q.filter(HarnessDecision.authority_level == authority_level)
    rows = q.order_by(HarnessDecision.created_at.desc()).limit(limit).all()
    return {
        "decisions": [
            {
                "id": d.id,
                "incident_id": d.incident_id,
                "policy_version": d.policy_version_tag,
                "proposed_action": d.proposed_action,
                "authority_level": d.authority_level,
                "decision": d.decision,
                "action_permitted": d.action_permitted,
                "requires_human_approval": d.requires_human_approval,
                "required_role": d.required_role,
                "incident_status": d.incident_status,
                "rationale": d.rationale,
                "created_at": d.created_at,
            }
            for d in rows
        ]
    }


@router.post("/policy/update")
def create_new_policy_version(
    payload: PolicyUpdateRequest,
    current_user: User = Depends(require_role("senior_analyst")),
    db: Session = Depends(get_db),
):
    """Create and activate a new versioned Harness policy (preserves prior versions for audit)."""
    if payload.low_risk_threshold >= payload.high_risk_threshold:
        raise HTTPException(
            status_code=400,
            detail="low_risk_threshold must be strictly less than high_risk_threshold.",
        )

    active = get_active_policy(db)
    db.query(PolicyVersion).update({PolicyVersion.is_active: False})

    version_tag = f"policy-v{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    new_policy = PolicyVersion(
        version_tag=version_tag,
        description=payload.description,
        low_risk_threshold=payload.low_risk_threshold,
        high_risk_threshold=payload.high_risk_threshold,
        min_confidence_threshold=payload.min_confidence_threshold,
        weights_json=active.weights_json,
        zone_impact_json=active.zone_impact_json,
        action_policies_json=active.action_policies_json,
        is_active=True,
    )
    db.add(new_policy)
    db.commit()

    record_audit_event(
        db,
        event_type="POLICY_UPDATED",
        component="harness",
        action="UPDATE_POLICY",
        outcome="SUCCESS",
        user=current_user,
        details={
            "version_tag": version_tag,
            "low_risk_threshold": payload.low_risk_threshold,
            "high_risk_threshold": payload.high_risk_threshold,
            "min_confidence_threshold": payload.min_confidence_threshold,
        },
    )
    return {"message": "Policy updated.", "version_tag": version_tag}
