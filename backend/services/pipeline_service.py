"""End-to-end backend orchestration: Event -> ML Detection -> Risk -> Harness -> HITL / Simulator."""

import uuid
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models.orm import (
    HarnessDecision,
    ModelVersion,
    NetworkEvent,
    PolicyVersion,
    RiskAssessment,
    ThreatDetection,
    User,
)
from backend.services.audit_service import record_audit_event
from harness.policy_engine import HarnessPolicyEngine
from harness.risk_engine import RiskAssessmentEngine, recommend_action_for_detection
from hitl.review_manager import ReviewManager
from ml.preprocessing.pipeline import CybersecurityPreprocessor
from ml.training.trainer import ModelBundle, predict_single_event
from simulator.response_simulator import ResponseSimulator


def get_active_policy(db: Session) -> PolicyVersion:
    """Return the active PolicyVersion from DB."""
    policy = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.is_active == True)  # noqa: E712
        .order_by(PolicyVersion.id.desc())
        .first()
    )
    if not policy:
        raise RuntimeError("No active PolicyVersion found. Run database/init_db.py first.")
    return policy


def get_active_model_and_preprocessor(db: Session) -> tuple[ModelVersion, ModelBundle, CybersecurityPreprocessor]:
    """Load the active ModelVersion and its persisted ModelBundle & CybersecurityPreprocessor."""
    mv = (
        db.query(ModelVersion)
        .filter(ModelVersion.is_active == True)  # noqa: E712
        .order_by(ModelVersion.id.desc())
        .first()
    )
    if not mv:
        mv = db.query(ModelVersion).order_by(ModelVersion.id.desc()).first()
    if not mv:
        raise RuntimeError("No trained ML model registered yet. Train a model first via /api/ml/train.")

    bundle = ModelBundle.load(mv.model_path)
    preprocessor = CybersecurityPreprocessor.load(mv.preprocessor_path)
    return mv, bundle, preprocessor


def build_risk_and_harness_engines(policy: PolicyVersion) -> tuple[RiskAssessmentEngine, HarnessPolicyEngine]:
    """Instantiate independent Risk and Harness engines from active PolicyVersion."""
    risk_engine = RiskAssessmentEngine(
        policy_version_tag=policy.version_tag,
        low_risk_threshold=policy.low_risk_threshold,
        high_risk_threshold=policy.high_risk_threshold,
        min_confidence_threshold=policy.min_confidence_threshold,
        weights=policy.weights_json,
        zone_impacts=policy.zone_impact_json,
        action_policies=policy.action_policies_json,
    )
    harness_engine = HarnessPolicyEngine(
        action_policies=policy.action_policies_json,
        min_confidence_threshold=policy.min_confidence_threshold,
    )
    return risk_engine, harness_engine


def process_network_event_pipeline(
    db: Session,
    *,
    features: Dict[str, Any],
    airport_zone: str,
    src_ip: Optional[str],
    dst_ip: Optional[str],
    dst_port: Optional[int],
    protocol: Optional[str],
    dataset_source: str,
    is_synthetic: bool,
    ground_truth_label: Optional[str],
    proposed_action_override: Optional[str],
    auto_execute_if_permitted: bool,
    actor: Optional[User] = None,
    loaded_artifacts: Optional[tuple[ModelVersion, ModelBundle, CybersecurityPreprocessor]] = None,
    include_shap: bool = True,
) -> Dict[str, Any]:
    """
    Execute the complete research pipeline:
      1. Persist NetworkEvent
      2. Run ML Detection (prediction + confidence + SHAP) -> ThreatDetection
      3. Run Risk Assessment Engine -> RiskAssessment
      4. Run Risk-Adaptive Harness Engine -> HarnessDecision
      5. Route to HITL queue OR execute Level-1 permitted simulation (never bypassing Harness)
      6. Write AuditLogs
    """
    mv, bundle, preprocessor = loaded_artifacts or get_active_model_and_preprocessor(db)
    policy = get_active_policy(db)
    risk_engine, harness_engine = build_risk_and_harness_engines(policy)

    incident_id = f"INC-{uuid.uuid4().hex[:10].upper()}"

    net_event = NetworkEvent(
        incident_id=incident_id,
        dataset_source=dataset_source,
        is_synthetic=is_synthetic,
        airport_zone=airport_zone,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        ground_truth_label=ground_truth_label,
        features_json=features,
    )
    db.add(net_event)
    db.flush()

    pred = predict_single_event(bundle, preprocessor, features, include_shap=include_shap)
    recommended_action = proposed_action_override or recommend_action_for_detection(
        pred["predicted_class"],
        pred["attack_category"],
        airport_zone,
    )

    detection = ThreatDetection(
        incident_id=incident_id,
        network_event_id=net_event.id,
        model_version_id=mv.id,
        model_version_tag=mv.version_tag,
        predicted_class=pred["predicted_class"],
        attack_category=pred["attack_category"],
        confidence=pred["confidence"],
        recommended_action=recommended_action,
        top_features_json=pred["top_features"],
        shap_explanation_json=pred["shap_explanation"],
    )
    db.add(detection)
    db.flush()

    risk_res = risk_engine.assess(
        predicted_class=pred["predicted_class"],
        attack_category=pred["attack_category"],
        confidence=pred["confidence"],
        airport_zone=airport_zone,
        proposed_action=recommended_action,
    )

    risk_row = RiskAssessment(
        incident_id=incident_id,
        threat_detection_id=detection.id,
        policy_version_id=policy.id,
        policy_version_tag=policy.version_tag,
        threat_severity=risk_res.threat_severity,
        prediction_confidence=risk_res.prediction_confidence,
        operational_impact=risk_res.operational_impact,
        action_permission_score=risk_res.action_permission_score,
        action_reversibility=risk_res.action_reversibility,
        risk_score=risk_res.risk_score,
        risk_category=risk_res.risk_category,
        factor_explanations_json=risk_res.factor_explanations,
    )
    db.add(risk_row)
    db.flush()

    target_entity = f"sim://{airport_zone}/{src_ip or 'flow-node'}"
    harness_eval = harness_engine.evaluate(
        risk=risk_res,
        proposed_action=recommended_action,
        target_entity=target_entity,
    )

    harness_row = HarnessDecision(
        incident_id=incident_id,
        risk_assessment_id=risk_row.id,
        policy_version_id=policy.id,
        policy_version_tag=policy.version_tag,
        proposed_action=harness_eval.proposed_action,
        authority_level=harness_eval.authority_level,
        decision=harness_eval.decision,
        action_permitted=harness_eval.action_permitted,
        requires_human_approval=harness_eval.requires_human_approval,
        required_role=harness_eval.required_role,
        incident_status=harness_eval.incident_status,
        rationale=harness_eval.rationale,
        validation_details_json=harness_eval.validation_details,
        authorization_token=harness_eval.authorization_token,
    )
    db.add(harness_row)
    db.flush()

    if harness_eval.requires_human_approval:
        ReviewManager.ensure_review_entry(db, harness_row)

    record_audit_event(
        db,
        event_type="INCIDENT_EVALUATED",
        incident_id=incident_id,
        user=actor,
        component="harness",
        action=harness_eval.decision,
        outcome="SUCCESS" if harness_eval.action_permitted else "HELD",
        details={
            "predicted_class": pred["predicted_class"],
            "attack_category": pred["attack_category"],
            "confidence": pred["confidence"],
            "risk_score": risk_res.risk_score,
            "risk_category": risk_res.risk_category,
            "authority_level": harness_eval.authority_level,
            "proposed_action": harness_eval.proposed_action,
            "airport_zone": airport_zone,
        },
        commit=False,
    )
    db.commit()
    db.refresh(harness_row)

    sim_action = None
    if auto_execute_if_permitted and harness_row.action_permitted and not harness_row.requires_human_approval:
        sim_action = ResponseSimulator.execute_authorized_action(
            db,
            incident_id=incident_id,
            authorization_token=harness_row.authorization_token,
            actor=actor,
        )

    return {
        "incident_id": incident_id,
        "airport_zone": airport_zone,
        "dataset_source": dataset_source,
        "is_synthetic": is_synthetic,
        "detection": {
            "predicted_class": pred["predicted_class"],
            "attack_category": pred["attack_category"],
            "confidence": pred["confidence"],
            "model_version": mv.version_tag,
            "recommended_action": recommended_action,
            "top_features": pred["top_features"],
            "shap_explanation": pred["shap_explanation"],
        },
        "risk": {
            "risk_score": risk_res.risk_score,
            "risk_category": risk_res.risk_category,
            "threat_severity": risk_res.threat_severity,
            "operational_impact": risk_res.operational_impact,
            "action_permission_score": risk_res.action_permission_score,
            "action_reversibility": risk_res.action_reversibility,
            "policy_version": policy.version_tag,
            "factor_explanations": risk_res.factor_explanations,
        },
        "harness": {
            "authority_level": harness_row.authority_level,
            "decision": harness_row.decision,
            "action_permitted": harness_row.action_permitted,
            "requires_human_approval": harness_row.requires_human_approval,
            "required_role": harness_row.required_role,
            "incident_status": harness_row.incident_status,
            "rationale": harness_row.rationale,
            "authorization_token": harness_row.authorization_token,
        },
        "simulated_action": (
            {
                "id": sim_action.id,
                "action_type": sim_action.action_type,
                "target_entity": sim_action.target_entity,
                "execution_mode": sim_action.execution_mode,
                "status": sim_action.status,
                "details": sim_action.details_json,
            }
            if sim_action
            else None
        ),
    }
