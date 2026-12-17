"""HITL review queue manager aggregating incident, ML, risk, and Harness context."""

from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.models.orm import (
    HarnessDecision,
    HumanReview,
    NetworkEvent,
    RiskAssessment,
    ThreatDetection,
)


class ReviewManager:
    """Manages pending and completed HITL review items."""

    @staticmethod
    def ensure_review_entry(db: Session, harness_decision: HarnessDecision) -> HumanReview:
        """Create a PENDING HumanReview entry for a Harness decision requiring human action."""
        existing = (
            db.query(HumanReview)
            .filter(HumanReview.harness_decision_id == harness_decision.id)
            .first()
        )
        if existing:
            return existing

        review = HumanReview(
            incident_id=harness_decision.incident_id,
            harness_decision_id=harness_decision.id,
            status="PENDING",
        )
        db.add(review)
        db.flush()
        return review

    @staticmethod
    def list_reviews(
        db: Session,
        status_filter: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve enriched HITL review queue entries with full threat, risk, and Harness context."""
        query = (
            db.query(
                HumanReview,
                HarnessDecision,
                RiskAssessment,
                ThreatDetection,
                NetworkEvent,
            )
            .join(HarnessDecision, HumanReview.harness_decision_id == HarnessDecision.id)
            .join(RiskAssessment, HarnessDecision.risk_assessment_id == RiskAssessment.id)
            .join(ThreatDetection, RiskAssessment.threat_detection_id == ThreatDetection.id)
            .join(NetworkEvent, ThreatDetection.network_event_id == NetworkEvent.id)
        )
        if status_filter:
            query = query.filter(HumanReview.status == status_filter.upper())

        rows = query.order_by(HumanReview.created_at.desc()).limit(limit).all()

        results: List[Dict[str, Any]] = []
        for review, hd, ra, td, ne in rows:
            results.append(
                {
                    "review_id": review.id,
                    "incident_id": review.incident_id,
                    "review_status": review.status,
                    "airport_zone": ne.airport_zone,
                    "src_ip": ne.src_ip,
                    "dst_ip": ne.dst_ip,
                    "predicted_class": td.predicted_class,
                    "threat_type": td.attack_category or td.predicted_class,
                    "confidence": td.confidence,
                    "risk_score": ra.risk_score,
                    "risk_category": ra.risk_category,
                    "threat_severity": ra.threat_severity,
                    "operational_impact": ra.operational_impact,
                    "ai_recommendation": td.recommended_action,
                    "harness_authority_level": hd.authority_level,
                    "harness_decision": hd.decision,
                    "explanation": hd.rationale,
                    "required_authorization": hd.required_role,
                    "incident_status": hd.incident_status,
                    "reviewer_username": review.reviewer_username,
                    "decision_reason": review.decision_reason,
                    "escalated_to_role": review.escalated_to_role,
                    "created_at": review.created_at,
                    "decided_at": review.decided_at,
                }
            )
        return results
