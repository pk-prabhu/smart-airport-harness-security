# Database Architecture & Schema Explanation (`smart_airport_security`)

The database is implemented with **SQLAlchemy 2.0** ([backend/models/orm.py](file:///c:/Harness_Ieee/backend/models/orm.py)) and documented in PostgreSQL DDL ([database/schema/schema.sql](file:///c:/Harness_Ieee/database/schema/schema.sql)). It connects to PostgreSQL when configured and falls back cleanly to local SQLite if PostgreSQL is unavailable.

## Entity-Relationship Diagram

```mermaid
erDiagram
    users ||--o{ human_reviews : "reviews"
    users ||--o{ audit_logs : "performs"
    network_events ||--o{ threat_detections : "analyzed_by"
    model_versions ||--o{ model_metrics : "evaluated_in"
    model_versions ||--o{ threat_detections : "produces"
    threat_detections ||--o{ risk_assessments : "scored_by"
    policy_versions ||--o{ risk_assessments : "governs"
    policy_versions ||--o{ harness_decisions : "governs"
    risk_assessments ||--o{ harness_decisions : "authorizes_via"
    harness_decisions ||--o| human_reviews : "routed_to"
    harness_decisions ||--o{ response_actions : "permits"
```

## Table Reference (11 Core Tables)

1. **`users`** — Stores SOC operators (`id`, `username`, `email`, `full_name`, `hashed_password`, `role`, `is_active`, `created_at`, `last_login_at`). Passwords are salted `bcrypt` hashes; plaintext is never stored.
2. **`network_events`** — Stores inspected flow records (`id`, `incident_id`, `dataset_source`, `is_synthetic`, `airport_zone`, `src_ip`, `dst_ip`, `dst_port`, `protocol`, `ground_truth_label`, `features_json`, `created_at`).
3. **`threat_detections`** — Stores ML outputs (`id`, `incident_id`, `network_event_id` FK, `model_version_id` FK, `model_version_tag`, `predicted_class`, `attack_category`, `confidence`, `recommended_action`, `top_features_json`, `shap_explanation_json`, `created_at`).
4. **`risk_assessments`** — Stores independent 5-factor risk calculations (`threat_severity`, `prediction_confidence`, `operational_impact`, `action_permission_score`, `action_reversibility`, `risk_score`, `risk_category`, `factor_explanations_json`, `policy_version_id` FK).
5. **`harness_decisions`** — Stores authoritative Harness gate decisions (`authority_level`, `decision`, `action_permitted`, `requires_human_approval`, `required_role`, `incident_status`, `rationale`, `validation_details_json`, `authorization_token`).
6. **`human_reviews`** — Stores HITL queue items & decisions (`harness_decision_id` unique FK preventing duplicate reviews, `reviewer_id` FK, `status` [`PENDING`, `APPROVED`, `REJECTED`, `ESCALATED`], `decision_reason`, `escalated_to_role`, `decided_at`).
7. **`response_actions`** — Stores isolated simulation executions (`harness_decision_id` FK, `action_type`, `target_entity`, `execution_mode='SIMULATION_ONLY'`, `status`, `authorized_by`, `details_json`, `executed_at`).
8. **`audit_logs`** — Chronological audit trail across `auth`, `database`, `dataset`, `ml`, `harness`, `hitl`, and `simulator` (`event_type`, `incident_id`, `user_id` FK, `actor_username`, `component`, `action`, `outcome`, `details_json`). Also persists revoked JWT `jti` entries on logout.
9. **`model_metrics`** — Empirical test evaluation metrics per model (`accuracy`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `roc_auc`, `confusion_matrix_json`, `classification_report_json`, `feature_importance_json`).
10. **`model_versions`** — Registry of trained `.joblib` models and preprocessors (`version_tag`, `algorithm`, `dataset_name`, `feature_count`, `class_labels_json`, `hyperparameters_json`, `model_path`, `preprocessor_path`, `is_active`).
11. **`policy_versions`** — Versioned Risk & Harness configuration (`version_tag`, `low_risk_threshold`, `high_risk_threshold`, `min_confidence_threshold`, `weights_json`, `zone_impact_json`, `action_policies_json`, `is_active`).
