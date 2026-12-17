"""SOC Dashboard aggregated metrics and chart data router."""

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user
from backend.models.orm import (
    HarnessDecision,
    HumanReview,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
    ThreatDetection,
    User,
)

router = APIRouter(prefix="/api/dashboard", tags=["SOC Dashboard"])


@router.get("/overview")
def get_dashboard_overview(
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Compute live SOC overview counters and distributions from the database."""
    total_events = db.query(NetworkEvent).count()
    benign_events = db.query(ThreatDetection).filter(ThreatDetection.predicted_class == "BENIGN").count()
    detected_attacks = db.query(ThreatDetection).filter(ThreatDetection.predicted_class == "MALICIOUS").count()

    high_risk = db.query(RiskAssessment).filter(RiskAssessment.risk_category == "HIGH").count()
    medium_risk = db.query(RiskAssessment).filter(RiskAssessment.risk_category == "MEDIUM").count()
    low_risk = db.query(RiskAssessment).filter(RiskAssessment.risk_category == "LOW").count()
    uncertain_risk = db.query(RiskAssessment).filter(RiskAssessment.risk_category == "UNCERTAIN").count()

    pending_reviews = db.query(HumanReview).filter(HumanReview.status.in_(["PENDING", "ESCALATED"])).count()
    approved_actions = db.query(HumanReview).filter(HumanReview.status == "APPROVED").count()
    rejected_actions = db.query(HumanReview).filter(HumanReview.status == "REJECTED").count()
    executed_simulations = db.query(ResponseAction).count()

    attack_cat_rows = (
        db.query(ThreatDetection.attack_category, func.count(ThreatDetection.id))
        .group_by(ThreatDetection.attack_category)
        .all()
    )
    attack_categories = {str(k or "UNKNOWN"): int(v) for k, v in attack_cat_rows}

    authority_rows = (
        db.query(HarnessDecision.authority_level, func.count(HarnessDecision.id))
        .group_by(HarnessDecision.authority_level)
        .all()
    )
    authority_distribution = {str(k): int(v) for k, v in authority_rows}

    response_rows = (
        db.query(ResponseAction.action_type, func.count(ResponseAction.id))
        .group_by(ResponseAction.action_type)
        .all()
    )
    response_distribution = {str(k): int(v) for k, v in response_rows}

    zone_rows = (
        db.query(NetworkEvent.airport_zone, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.airport_zone)
        .all()
    )
    zone_distribution = {str(k): int(v) for k, v in zone_rows}

    return {
        "metrics": {
            "total_network_events": total_events,
            "benign_events": benign_events,
            "detected_attacks": detected_attacks,
            "critical_threats": high_risk,
            "medium_risk_threats": medium_risk,
            "low_risk_threats": low_risk,
            "uncertain_threats": uncertain_risk,
            "pending_reviews": pending_reviews,
            "approved_actions": approved_actions,
            "rejected_actions": rejected_actions,
            "executed_simulations": executed_simulations,
        },
        "charts": {
            "threat_distribution": {"BENIGN": benign_events, "MALICIOUS": detected_attacks},
            "attack_categories": attack_categories,
            "risk_distribution": {
                "LOW": low_risk,
                "MEDIUM": medium_risk,
                "HIGH": high_risk,
                "UNCERTAIN": uncertain_risk,
            },
            "authority_distribution": authority_distribution,
            "human_review_stats": {
                "PENDING_OR_ESCALATED": pending_reviews,
                "APPROVED": approved_actions,
                "REJECTED": rejected_actions,
            },
            "response_stats": response_distribution,
            "zone_distribution": zone_distribution,
        },
    }
