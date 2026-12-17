-- PostgreSQL Schema for smart_airport_security
-- Generated to match backend/models/orm.py (11 core tables)

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(128) NOT NULL UNIQUE,
    full_name VARCHAR(128) NOT NULL,
    hashed_password VARCHAR(256) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'analyst',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS network_events (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL UNIQUE,
    dataset_source VARCHAR(64) NOT NULL DEFAULT 'CIC-IDS2017',
    is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    airport_zone VARCHAR(64) NOT NULL DEFAULT 'Terminal_WiFi',
    src_ip VARCHAR(64),
    dst_ip VARCHAR(64),
    dst_port INTEGER,
    protocol VARCHAR(16),
    ground_truth_label VARCHAR(64),
    features_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_versions (
    id SERIAL PRIMARY KEY,
    version_tag VARCHAR(64) NOT NULL UNIQUE,
    algorithm VARCHAR(64) NOT NULL,
    dataset_name VARCHAR(64) NOT NULL,
    feature_count INTEGER NOT NULL,
    class_labels_json JSONB NOT NULL,
    hyperparameters_json JSONB NOT NULL,
    model_path VARCHAR(256) NOT NULL,
    preprocessor_path VARCHAR(256) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_metrics (
    id SERIAL PRIMARY KEY,
    model_version_id INTEGER NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
    split_name VARCHAR(32) NOT NULL DEFAULT 'test',
    sample_count INTEGER NOT NULL,
    accuracy DOUBLE PRECISION NOT NULL,
    precision DOUBLE PRECISION NOT NULL,
    recall DOUBLE PRECISION NOT NULL,
    f1_score DOUBLE PRECISION NOT NULL,
    false_positive_rate DOUBLE PRECISION NOT NULL,
    roc_auc DOUBLE PRECISION,
    confusion_matrix_json JSONB NOT NULL,
    classification_report_json JSONB NOT NULL,
    feature_importance_json JSONB NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policy_versions (
    id SERIAL PRIMARY KEY,
    version_tag VARCHAR(64) NOT NULL UNIQUE,
    description TEXT NOT NULL,
    low_risk_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.35,
    high_risk_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.70,
    min_confidence_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.60,
    weights_json JSONB NOT NULL,
    zone_impact_json JSONB NOT NULL,
    action_policies_json JSONB NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_detections (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL,
    network_event_id INTEGER NOT NULL REFERENCES network_events(id) ON DELETE CASCADE,
    model_version_id INTEGER REFERENCES model_versions(id) ON DELETE SET NULL,
    model_version_tag VARCHAR(64) NOT NULL,
    predicted_class VARCHAR(32) NOT NULL,
    attack_category VARCHAR(64),
    confidence DOUBLE PRECISION NOT NULL,
    recommended_action VARCHAR(64) NOT NULL,
    top_features_json JSONB NOT NULL,
    shap_explanation_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL,
    threat_detection_id INTEGER NOT NULL REFERENCES threat_detections(id) ON DELETE CASCADE,
    policy_version_id INTEGER REFERENCES policy_versions(id) ON DELETE SET NULL,
    policy_version_tag VARCHAR(64) NOT NULL,
    threat_severity DOUBLE PRECISION NOT NULL,
    prediction_confidence DOUBLE PRECISION NOT NULL,
    operational_impact DOUBLE PRECISION NOT NULL,
    action_permission_score DOUBLE PRECISION NOT NULL,
    action_reversibility DOUBLE PRECISION NOT NULL,
    risk_score DOUBLE PRECISION NOT NULL,
    risk_category VARCHAR(16) NOT NULL,
    factor_explanations_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness_decisions (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL UNIQUE,
    risk_assessment_id INTEGER NOT NULL REFERENCES risk_assessments(id) ON DELETE CASCADE,
    policy_version_id INTEGER REFERENCES policy_versions(id) ON DELETE SET NULL,
    policy_version_tag VARCHAR(64) NOT NULL,
    proposed_action VARCHAR(64) NOT NULL,
    authority_level VARCHAR(32) NOT NULL,
    decision VARCHAR(32) NOT NULL,
    action_permitted BOOLEAN NOT NULL DEFAULT FALSE,
    requires_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    required_role VARCHAR(32) NOT NULL DEFAULT 'analyst',
    incident_status VARCHAR(32) NOT NULL DEFAULT 'PENDING_REVIEW',
    rationale TEXT NOT NULL,
    validation_details_json JSONB NOT NULL,
    authorization_token VARCHAR(128) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS human_reviews (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL UNIQUE,
    harness_decision_id INTEGER NOT NULL UNIQUE REFERENCES harness_decisions(id) ON DELETE CASCADE,
    reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewer_username VARCHAR(64),
    status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    decision_reason TEXT,
    escalated_to_role VARCHAR(32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS response_actions (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL,
    harness_decision_id INTEGER NOT NULL REFERENCES harness_decisions(id) ON DELETE CASCADE,
    action_type VARCHAR(64) NOT NULL,
    target_entity VARCHAR(128) NOT NULL,
    execution_mode VARCHAR(32) NOT NULL DEFAULT 'SIMULATION_ONLY',
    status VARCHAR(32) NOT NULL DEFAULT 'EXECUTED',
    authorized_by VARCHAR(64) NOT NULL,
    details_json JSONB NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    incident_id VARCHAR(64),
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_username VARCHAR(64) NOT NULL DEFAULT 'system',
    component VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    details_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_audit_component_created ON audit_logs (component, created_at);
CREATE INDEX IF NOT EXISTS ix_harness_status_level ON harness_decisions (incident_status, authority_level);
CREATE INDEX IF NOT EXISTS ix_threat_incident ON threat_detections (incident_id);
CREATE INDEX IF NOT EXISTS ix_risk_incident ON risk_assessments (incident_id);
CREATE INDEX IF NOT EXISTS ix_response_incident ON response_actions (incident_id);
