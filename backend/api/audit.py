"""Audit logging, incident search, and CSV/JSON report export router."""

from typing import Optional
from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user
from backend.models.orm import (
    AuditLog,
    HarnessDecision,
    HumanReview,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
    ThreatDetection,
    User,
)
from backend.services.audit_service import export_audit_logs_csv

router = APIRouter(prefix="/api/audit", tags=["Audit & Reporting"])


@router.get("/logs")
def get_audit_logs(
    component: Optional[str] = Query(default=None),
    outcome: Optional[str] = Query(default=None),
    incident_id: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve filtered chronological audit logs."""
    q = db.query(AuditLog)
    if component:
        q = q.filter(AuditLog.component == component)
    if outcome:
        q = q.filter(AuditLog.outcome == outcome)
    if incident_id:
        q = q.filter(AuditLog.incident_id == incident_id)

    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return {
        "count": len(rows),
        "logs": [
            {
                "id": r.id,
                "created_at": r.created_at,
                "event_type": r.event_type,
                "incident_id": r.incident_id,
                "actor_username": r.actor_username,
                "component": r.component,
                "action": r.action,
                "outcome": r.outcome,
                "details": r.details_json,
            }
            for r in rows
        ],
    }


@router.get("/incidents")
def get_full_incidents(
    risk_category: Optional[str] = Query(default=None),
    predicted_class: Optional[str] = Query(default=None),
    airport_zone: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Retrieve end-to-end joined incident records across Event, Detection, Risk, Harness, HITL, and Simulator."""
    q = (
        db.query(NetworkEvent, ThreatDetection, RiskAssessment, HarnessDecision)
        .join(ThreatDetection, ThreatDetection.network_event_id == NetworkEvent.id)
        .join(RiskAssessment, RiskAssessment.threat_detection_id == ThreatDetection.id)
        .join(HarnessDecision, HarnessDecision.risk_assessment_id == RiskAssessment.id)
    )
    if risk_category:
        q = q.filter(RiskAssessment.risk_category == risk_category.upper())
    if predicted_class:
        q = q.filter(ThreatDetection.predicted_class == predicted_class.upper())
    if airport_zone:
        q = q.filter(NetworkEvent.airport_zone == airport_zone)

    rows = q.order_by(NetworkEvent.created_at.desc()).limit(limit).all()

    incidents = []
    for ne, td, ra, hd in rows:
        hr = db.query(HumanReview).filter(HumanReview.harness_decision_id == hd.id).first()
        sim = (
            db.query(ResponseAction)
            .filter(ResponseAction.harness_decision_id == hd.id)
            .order_by(ResponseAction.executed_at.desc())
            .first()
        )
        incidents.append(
            {
                "incident_id": ne.incident_id,
                "created_at": ne.created_at,
                "dataset_source": ne.dataset_source,
                "is_synthetic": ne.is_synthetic,
                "airport_zone": ne.airport_zone,
                "src_ip": ne.src_ip,
                "dst_ip": ne.dst_ip,
                "dst_port": ne.dst_port,
                "ground_truth_label": ne.ground_truth_label,
                "predicted_class": td.predicted_class,
                "attack_category": td.attack_category,
                "confidence": td.confidence,
                "model_version": td.model_version_tag,
                "recommended_action": td.recommended_action,
                "shap_explanation": td.shap_explanation_json,
                "threat_severity": ra.threat_severity,
                "operational_impact": ra.operational_impact,
                "risk_score": ra.risk_score,
                "risk_category": ra.risk_category,
                "factor_explanations": ra.factor_explanations_json,
                "authority_level": hd.authority_level,
                "harness_decision": hd.decision,
                "action_permitted": hd.action_permitted,
                "incident_status": hd.incident_status,
                "rationale": hd.rationale,
                "authorization_token": hd.authorization_token if hd.action_permitted else None,
                "hitl_status": hr.status if hr else "NOT_REQUIRED",
                "hitl_reviewer": hr.reviewer_username if hr else None,
                "simulated_action": sim.action_type if sim else None,
            }
        )
    return {"count": len(incidents), "incidents": incidents}


@router.get("/export/csv")
def export_audit_csv(
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Export audit logs as downloadable CSV."""
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(2000).all()
    csv_text = export_audit_logs_csv(rows)
    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=smart_airport_audit_logs.csv"},
    )
