# Complete Project Documentation — Smart Airport Risk-Adaptive HITL AI Security Framework

## 1. Executive Summary
This project implements a full-stack, research-oriented cybersecurity decision-support framework tailored for **Smart Airport Cyber-Physical Infrastructure**. Unlike naive intrusion detection prototypes that couple machine learning classification directly to automated containment, this framework enforces a strict architectural boundary:

1. **Detection (`ml/`)** produces classifications, attack categories, confidence scores, and SHAP explanations.
2. **Risk Assessment (`harness/risk_engine.py`)** independently computes a 5-factor operational risk score combining Threat Severity, Prediction Confidence, Operational Impact, Action Permission Deficit, and Action Irreversibility.
3. **Risk-Adaptive Harness (`harness/policy_engine.py`)** governs AI authority across four tiers (`LEVEL_1_LOW`, `LEVEL_2_MEDIUM`, `LEVEL_3_HIGH`, `UNCERTAIN`), guaranteeing that uncertain or high-consequence recommendations never execute autonomously.
4. **Human-in-the-Loop (`hitl/`)** manages pending queues, RBAC-enforced operator decisions (`APPROVE`, `REJECT`, `ESCALATE`), duplicate-decision prevention, and auditability.
5. **Isolated Simulator (`simulator/`)** executes strictly local simulation actions only when authorized by a valid Harness decision token (and human approval when required).
6. **Persistence & Visualization (`backend/`, `dashboard/`)** store every event, risk score, decision, review, simulation, and audit trail in PostgreSQL/SQLite and expose them via FastAPI and a 12-page Streamlit SOC dashboard.

---

## 2. Module-by-Module Technical Breakdown

### 2.1 Backend (`backend/`)
- [config.py](file:///c:/Harness_Ieee/backend/config.py): Loads `.env` settings, thresholds, paths, and ensures runtime directories exist.
- [database.py](file:///c:/Harness_Ieee/backend/database.py): Builds SQLAlchemy engine for PostgreSQL (`smart_airport_security`) with automatic fallback to SQLite (`smart_airport_security.db`) if PostgreSQL is not running locally.
- [orm.py](file:///c:/Harness_Ieee/backend/models/orm.py): Defines all 11 normalized relational tables with foreign keys, indexes, and uniqueness constraints.
- [auth_service.py](file:///c:/Harness_Ieee/backend/services/auth_service.py): Implements salted `bcrypt` hashing, PyJWT token generation (`HS256` with `jti`), persistent token revocation on logout, and RBAC hierarchy (`viewer < analyst < senior_analyst < admin`).
- [pipeline_service.py](file:///c:/Harness_Ieee/backend/services/pipeline_service.py): Connects `NetworkEvent` -> `ThreatDetection` -> `RiskAssessment` -> `HarnessDecision` -> (`HumanReview` or `ResponseSimulator`) -> `AuditLog`.
- [main.py](file:///c:/Harness_Ieee/backend/main.py): Mounts 9 modular API routers, CORS middleware, lifespan initialization, and `/health`.

### 2.2 Machine Learning & Data (`ml/`)
- [loader.py](file:///c:/Harness_Ieee/ml/dataset/loader.py): Loads CIC-IDS2017, UNSW-NB15, and custom CSVs, strips header whitespace, and isolates ID/leakage columns.
- [validator.py](file:///c:/Harness_Ieee/ml/dataset/validator.py): Generates JSON validation reports checking missing values, infinities, duplicates, class imbalance, and excluded leakage fields.
- [pipeline.py](file:///c:/Harness_Ieee/ml/preprocessing/pipeline.py): Splits train/test **before** fitting `SimpleImputer`, `OrdinalEncoder`, `VarianceThreshold`, `SelectKBest`, and `StandardScaler`, preventing data leakage. Persists the fitted pipeline via `joblib`.
- [trainer.py](file:///c:/Harness_Ieee/ml/training/trainer.py): Trains and persists `decision_tree`, `random_forest`, and `xgboost` binary detectors plus auxiliary multiclass attack-category classifiers when multiple attack labels exist.
- [evaluator.py](file:///c:/Harness_Ieee/ml/evaluation/evaluator.py): Calculates Accuracy, Precision, Recall, F1-score, FPR, ROC-AUC, confusion matrices, feature importances, and local SHAP attributions via `shap.TreeExplainer`.

### 2.3 Risk & Harness Engine (`harness/`)
- [risk_engine.py](file:///c:/Harness_Ieee/harness/risk_engine.py): Computes $R \in [0, 1]$ and assigns `LOW`, `MEDIUM`, `HIGH`, or `UNCERTAIN` with factor-level explanations.
- [action_validator.py](file:///c:/Harness_Ieee/harness/action_validator.py): Whitelists only safe simulation actions and blocks forbidden real-infrastructure commands.
- [permission_checker.py](file:///c:/Harness_Ieee/harness/permission_checker.py): Checks action auto-permission policies and enforces role-based human authorization.
- [policy_engine.py](file:///c:/Harness_Ieee/harness/policy_engine.py): Evaluates risk, confidence, impact, permission, and reversibility to assign authority levels and mint single-incident `authorization_token` gates.

### 2.4 HITL & Simulator (`hitl/`, `simulator/`)
- [review_manager.py](file:///c:/Harness_Ieee/hitl/review_manager.py): Joins review queue entries with full threat, risk, and Harness context.
- [approval_manager.py](file:///c:/Harness_Ieee/hitl/approval_manager.py): Enforces RBAC, mandatory decision reasons, escalation hold states, and duplicate-decision prevention (`UniqueConstraint` + state check).
- [response_simulator.py](file:///c:/Harness_Ieee/simulator/response_simulator.py): Verifies `HarnessDecision.action_permitted`, `authorization_token`, and `HumanReview.status == "APPROVED"` (when required) before writing `SIMULATION_ONLY` records.

### 2.5 Streamlit SOC Dashboard (`dashboard/`)
Provides 12 dark-navy cybersecurity pages backed directly by live FastAPI endpoints ([app.py](file:///c:/Harness_Ieee/dashboard/app.py), [api_client.py](file:///c:/Harness_Ieee/dashboard/api_client.py), [soc_pages.py](file:///c:/Harness_Ieee/dashboard/pages/soc_pages.py), [operations_pages.py](file:///c:/Harness_Ieee/dashboard/pages/operations_pages.py)).
