"""SQLAlchemy ORM models for all 11 tables in smart_airport_security."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """1. users — Operator accounts and role-based access control."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False, index=True)
    full_name = Column(String(128), nullable=False)
    hashed_password = Column(String(256), nullable=False)
    role = Column(String(32), nullable=False, default="analyst", index=True)  # admin, senior_analyst, analyst, viewer
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    reviews = relationship("HumanReview", back_populates="reviewer")
    audit_logs = relationship("AuditLog", back_populates="user")


class NetworkEvent(Base):
    """2. network_events — Telemetry / dataset records evaluated by the pipeline."""

    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), unique=True, nullable=False, index=True)
    dataset_source = Column(String(64), nullable=False, default="CIC-IDS2017", index=True)
    is_synthetic = Column(Boolean, nullable=False, default=False)
    airport_zone = Column(String(64), nullable=False, default="Terminal_WiFi", index=True)
    src_ip = Column(String(64), nullable=True)
    dst_ip = Column(String(64), nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    ground_truth_label = Column(String(64), nullable=True)
    features_json = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    detections = relationship("ThreatDetection", back_populates="network_event", cascade="all, delete-orphan")


class ModelVersion(Base):
    """10. model_versions — Registered trained ML models and artifact locations."""

    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True, index=True)
    version_tag = Column(String(64), unique=True, nullable=False, index=True)
    algorithm = Column(String(64), nullable=False, index=True)  # decision_tree, random_forest, xgboost
    dataset_name = Column(String(64), nullable=False)
    feature_count = Column(Integer, nullable=False)
    class_labels_json = Column(JSON, nullable=False)
    hyperparameters_json = Column(JSON, nullable=False)
    model_path = Column(String(256), nullable=False)
    preprocessor_path = Column(String(256), nullable=False)
    is_active = Column(Boolean, nullable=False, default=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    metrics = relationship("ModelMetric", back_populates="model_version", cascade="all, delete-orphan")
    detections = relationship("ThreatDetection", back_populates="model_version_ref")


class ModelMetric(Base):
    """9. model_metrics — Empirical evaluation metrics for each trained model version."""

    __tablename__ = "model_metrics"

    id = Column(Integer, primary_key=True, index=True)
    model_version_id = Column(Integer, ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    split_name = Column(String(32), nullable=False, default="test")
    sample_count = Column(Integer, nullable=False)
    accuracy = Column(Float, nullable=False)
    precision = Column(Float, nullable=False)
    recall = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    false_positive_rate = Column(Float, nullable=False)
    roc_auc = Column(Float, nullable=True)
    confusion_matrix_json = Column(JSON, nullable=False)
    classification_report_json = Column(JSON, nullable=False)
    feature_importance_json = Column(JSON, nullable=False)
    evaluated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    model_version = relationship("ModelVersion", back_populates="metrics")


class PolicyVersion(Base):
    """11. policy_versions — Versioned Risk & Harness configuration and thresholds."""

    __tablename__ = "policy_versions"

    id = Column(Integer, primary_key=True, index=True)
    version_tag = Column(String(64), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=False)
    low_risk_threshold = Column(Float, nullable=False, default=0.35)
    high_risk_threshold = Column(Float, nullable=False, default=0.70)
    min_confidence_threshold = Column(Float, nullable=False, default=0.60)
    weights_json = Column(JSON, nullable=False)
    zone_impact_json = Column(JSON, nullable=False)
    action_policies_json = Column(JSON, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    risk_assessments = relationship("RiskAssessment", back_populates="policy_version_ref")
    harness_decisions = relationship("HarnessDecision", back_populates="policy_version_ref")


class ThreatDetection(Base):
    """3. threat_detections — ML detection outputs separated from action authority."""

    __tablename__ = "threat_detections"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), nullable=False, index=True)
    network_event_id = Column(Integer, ForeignKey("network_events.id", ondelete="CASCADE"), nullable=False, index=True)
    model_version_id = Column(Integer, ForeignKey("model_versions.id", ondelete="SET NULL"), nullable=True, index=True)
    model_version_tag = Column(String(64), nullable=False)
    predicted_class = Column(String(32), nullable=False, index=True)  # BENIGN or MALICIOUS
    attack_category = Column(String(64), nullable=True, index=True)
    confidence = Column(Float, nullable=False)
    recommended_action = Column(String(64), nullable=False)
    top_features_json = Column(JSON, nullable=False)
    shap_explanation_json = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    network_event = relationship("NetworkEvent", back_populates="detections")
    model_version_ref = relationship("ModelVersion", back_populates="detections")
    risk_assessments = relationship("RiskAssessment", back_populates="threat_detection", cascade="all, delete-orphan")


class RiskAssessment(Base):
    """4. risk_assessments — Independent multi-factor risk calculations."""

    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), nullable=False, index=True)
    threat_detection_id = Column(Integer, ForeignKey("threat_detections.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_version_id = Column(Integer, ForeignKey("policy_versions.id", ondelete="SET NULL"), nullable=True)
    policy_version_tag = Column(String(64), nullable=False)
    threat_severity = Column(Float, nullable=False)
    prediction_confidence = Column(Float, nullable=False)
    operational_impact = Column(Float, nullable=False)
    action_permission_score = Column(Float, nullable=False)
    action_reversibility = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_category = Column(String(16), nullable=False, index=True)  # LOW, MEDIUM, HIGH, UNCERTAIN
    factor_explanations_json = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    threat_detection = relationship("ThreatDetection", back_populates="risk_assessments")
    policy_version_ref = relationship("PolicyVersion", back_populates="risk_assessments")
    harness_decisions = relationship("HarnessDecision", back_populates="risk_assessment", cascade="all, delete-orphan")


class HarnessDecision(Base):
    """5. harness_decisions — Authoritative gate decisions controlling AI actions."""

    __tablename__ = "harness_decisions"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), unique=True, nullable=False, index=True)
    risk_assessment_id = Column(Integer, ForeignKey("risk_assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_version_id = Column(Integer, ForeignKey("policy_versions.id", ondelete="SET NULL"), nullable=True)
    policy_version_tag = Column(String(64), nullable=False)
    proposed_action = Column(String(64), nullable=False)
    authority_level = Column(String(32), nullable=False, index=True)  # LEVEL_1_LOW, LEVEL_2_MEDIUM, LEVEL_3_HIGH, UNCERTAIN
    decision = Column(String(32), nullable=False, index=True)  # PERMIT_SIMULATION, REQUIRE_HUMAN_REVIEW, HOLD_FOR_AUTHORIZATION, REQUEST_INVESTIGATION, DENY
    action_permitted = Column(Boolean, nullable=False, default=False)
    requires_human_approval = Column(Boolean, nullable=False, default=True)
    required_role = Column(String(32), nullable=False, default="analyst")
    incident_status = Column(String(32), nullable=False, default="PENDING_REVIEW", index=True)
    rationale = Column(Text, nullable=False)
    validation_details_json = Column(JSON, nullable=False)
    authorization_token = Column(String(128), unique=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    risk_assessment = relationship("RiskAssessment", back_populates="harness_decisions")
    policy_version_ref = relationship("PolicyVersion", back_populates="harness_decisions")
    human_review = relationship("HumanReview", back_populates="harness_decision", uselist=False, cascade="all, delete-orphan")
    response_actions = relationship("ResponseAction", back_populates="harness_decision", cascade="all, delete-orphan")


class HumanReview(Base):
    """6. human_reviews — HITL operator review queue and immutable final decisions."""

    __tablename__ = "human_reviews"
    __table_args__ = (
        UniqueConstraint("harness_decision_id", name="uq_human_review_per_harness_decision"),
    )

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), unique=True, nullable=False, index=True)
    harness_decision_id = Column(Integer, ForeignKey("harness_decisions.id", ondelete="CASCADE"), nullable=False, index=True)
    reviewer_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    reviewer_username = Column(String(64), nullable=True)
    status = Column(String(24), nullable=False, default="PENDING", index=True)  # PENDING, APPROVED, REJECTED, ESCALATED
    decision_reason = Column(Text, nullable=True)
    escalated_to_role = Column(String(32), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)

    harness_decision = relationship("HarnessDecision", back_populates="human_review")
    reviewer = relationship("User", back_populates="reviews")


class ResponseAction(Base):
    """7. response_actions — Isolated simulated responses authorized by the Harness."""

    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), nullable=False, index=True)
    harness_decision_id = Column(Integer, ForeignKey("harness_decisions.id", ondelete="CASCADE"), nullable=False, index=True)
    action_type = Column(String(64), nullable=False, index=True)
    target_entity = Column(String(128), nullable=False)
    execution_mode = Column(String(32), nullable=False, default="SIMULATION_ONLY")
    status = Column(String(32), nullable=False, default="EXECUTED")
    authorized_by = Column(String(64), nullable=False)
    details_json = Column(JSON, nullable=False)
    executed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    harness_decision = relationship("HarnessDecision", back_populates="response_actions")


class AuditLog(Base):
    """8. audit_logs — End-to-end immutable audit log of all framework actions."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    incident_id = Column(String(64), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_username = Column(String(64), nullable=False, default="system")
    component = Column(String(64), nullable=False, index=True)  # auth, dataset, ml, risk, harness, hitl, simulator
    action = Column(String(64), nullable=False)
    outcome = Column(String(32), nullable=False)  # SUCCESS, DENIED, HELD, ERROR
    details_json = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="audit_logs")


Index("ix_audit_component_created", AuditLog.component, AuditLog.created_at)
Index("ix_harness_status_level", HarnessDecision.incident_status, HarnessDecision.authority_level)
