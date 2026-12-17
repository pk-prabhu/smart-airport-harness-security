"""Risk Assessment API router: risk scoring, factor retrieval, history, and policies."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user
from backend.models.orm import PolicyVersion, RiskAssessment, User
from backend.schemas.pipeline import RiskCalculateRequest
from backend.services.pipeline_service import build_risk_and_harness_engines, get_active_policy

router = APIRouter(prefix="/api/risk", tags=["Risk Assessment"])


@router.post("/calculate")
def calculate_risk_endpoint(
    payload: RiskCalculateRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Independently compute risk score, category, and factor explanations under active policy."""
    policy = get_active_policy(db)
    risk_engine, _ = build_risk_and_harness_engines(policy)
    result = risk_engine.assess(
        predicted_class=payload.predicted_class,
        attack_category=payload.attack_category,
        confidence=payload.confidence,
        airport_zone=payload.airport_zone,
        proposed_action=payload.proposed_action,
        severity_override=payload.severity_override,
        impact_override=payload.impact_override,
    )
    return {
        "policy_version": result.policy_version_tag,
        "risk_score": result.risk_score,
        "risk_category": result.risk_category,
        "threat_severity": result.threat_severity,
        "prediction_confidence": result.prediction_confidence,
        "operational_impact": result.operational_impact,
        "action_permission_score": result.action_permission_score,
        "action_reversibility": result.action_reversibility,
        "factor_explanations": result.factor_explanations,
    }


@router.get("/history")
def get_risk_history(
    limit: int = 100,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve stored risk assessments."""
    rows = db.query(RiskAssessment).order_by(RiskAssessment.created_at.desc()).limit(limit).all()
    return {
        "assessments": [
            {
                "id": r.id,
                "incident_id": r.incident_id,
                "policy_version": r.policy_version_tag,
                "threat_severity": r.threat_severity,
                "prediction_confidence": r.prediction_confidence,
                "operational_impact": r.operational_impact,
                "action_permission_score": r.action_permission_score,
                "action_reversibility": r.action_reversibility,
                "risk_score": r.risk_score,
                "risk_category": r.risk_category,
                "factor_explanations": r.factor_explanations_json,
                "created_at": r.created_at,
            }
            for r in rows
        ]
    }


@router.get("/policies")
def list_policies(
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve stored risk & Harness policy versions."""
    policies = db.query(PolicyVersion).order_by(PolicyVersion.id.desc()).all()
    return {
        "policies": [
            {
                "version_tag": p.version_tag,
                "description": p.description,
                "low_risk_threshold": p.low_risk_threshold,
                "high_risk_threshold": p.high_risk_threshold,
                "min_confidence_threshold": p.min_confidence_threshold,
                "weights": p.weights_json,
                "zone_impacts": p.zone_impact_json,
                "action_policies": p.action_policies_json,
                "is_active": p.is_active,
                "created_at": p.created_at,
            }
            for p in policies
        ]
    }
