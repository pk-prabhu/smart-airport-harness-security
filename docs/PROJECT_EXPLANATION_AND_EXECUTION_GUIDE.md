# Project Explanation and Execution Guide

This guide explains every design choice and operational flow so you can confidently present, demonstrate, and defend the project during reviews.

---

## 1. What We Built
A full-stack cyber-physical security decision-support platform for Smart Airports that detects network intrusions with Machine Learning, scores operational risk independently, constrains AI autonomy through a non-bypassable Risk-Adaptive Harness Policy Engine, routes uncertain/medium/high-risk cases to a Human-in-the-Loop (HITL) operator queue, executes approved actions only in an isolated Response Simulator, and records every event in an immutable audit database.

## 2. Why Python Was Selected
Python provides a unified ecosystem across **FastAPI** (async REST APIs), **Scikit-learn / XGBoost / SHAP** (ML & explainable AI), **Pandas / NumPy** (high-throughput flow preprocessing), **SQLAlchemy** (relational ORM), **Streamlit / Plotly** (rapid SOC dashboards), and **Pytest** (automated + security testing).

## 3. Why Each Technology Was Selected
- **FastAPI:** Automatic OpenAPI/Swagger UI (`/docs`), strict Pydantic v2 request validation, dependency-injected JWT/RBAC security.
- **Streamlit:** Enables interactive dark-navy SOC visualization with Plotly charts without separate Node/React build complexity.
- **PostgreSQL + SQLite Fallback + SQLAlchemy:** Production-grade ACID relational integrity (`smart_airport_security`) with zero-config SQLite fallback for portable Windows demonstrations.
- **Decision Tree, Random Forest, XGBoost:** Interpretable, fast, high-accuracy tabular classifiers well suited to CIC-IDS2017 flow features.
- **SHAP (`TreeExplainer`):** Explains *why* an incident was flagged using additive local feature attributions.
- **JWT + bcrypt:** Stateless bearer authentication with salted password hashing and `jti`-based logout invalidation.

## 4. How the Dataset Works
- **CIC-IDS2017** (primary) and **UNSW-NB15** (secondary) provide labeled network flow features (packet counts, flow duration, byte rates, TCP flags, inter-arrival times).
- `ml/dataset/loader.py` strips header whitespace, identifies dataset families, and separates identifier/leakage columns (`Flow ID`, `Source IP`, `Destination IP`, `Timestamp`).
- `ml/dataset/synthetic_demo.py` creates explicitly tagged `is_synthetic=True` benchmark scenarios in `data/scenarios/` so the system can be evaluated immediately before downloading multi-GB public datasets.

## 5. How Preprocessing Works
`ml/preprocessing/pipeline.py` enforces **zero data leakage**:
1. Drops exact duplicates and maps `+/-inf` to `NaN`.
2. Splits data into train/test (`stratified` or `temporal`) **before** computing statistics.
3. Fits `SimpleImputer(median)`, `OrdinalEncoder`, `StandardScaler`, `VarianceThreshold`, and `SelectKBest(f_classif)` **only on `X_train`**.
4. Transforms `X_test` and live inference events using the saved `.joblib` pipeline.

## 6. How ML Training Works
`ml/training/trainer.py` trains `decision_tree`, `random_forest`, and `xgboost` binary detectors (`BENIGN` vs `MALICIOUS`), plus an auxiliary attack-category classifier when >= 2 attack labels exist in training data. Models and metrics are saved in `ml/saved_models/` and indexed in `model_versions` and `model_metrics`.

## 7. How Predictions Work
`predict_single_event()` transforms incoming flow features using the saved preprocessor, computes `predicted_class`, `attack_category`, `confidence` (`predict_proba`), and top SHAP feature contributions. **Crucially, prediction never executes any action.**

## 8. How Risk Calculation Works
`harness/risk_engine.py` evaluates five independent factors:
$$R = w_S \cdot S + w_I \cdot I + w_P \cdot P + w_R \cdot (1 - R_{\text{rev}}) + w_U \cdot (1 - C)$$
- $S$: Threat severity from predicted class & attack category (kept strictly separate from confidence $C$)
- $I$: Operational impact of the target Smart Airport zone (e.g., `ATC_Radar_Telemetry` = 0.95 vs `Terminal_WiFi` = 0.25)
- $P$: Action permission deficit
- $R_{\text{rev}}$: Action reversibility
- $1 - C$: Model uncertainty penalty

## 9. What Harness Engineering Means in This Implementation
Harness Engineering treats the AI model as an *untrusted advisor* wrapped inside a deterministic, policy-enforced control boundary (`harness/policy_engine.py`). Even if an ML model outputs 99% confidence, the Harness checks action validity, role permissions, operational impact, and reversibility:
- `LEVEL_1_LOW`: Low risk, high confidence, explicitly auto-permitted, highly reversible -> `PERMIT_SIMULATION`
- `LEVEL_2_MEDIUM`: Medium risk or non-auto-permitted -> `REQUIRE_HUMAN_REVIEW`
- `LEVEL_3_HIGH`: High risk, critical airport zone ($I \ge 0.85$), or low reversibility ($< 0.50$) -> `HOLD_FOR_AUTHORIZATION`
- `UNCERTAIN`: Confidence $< \tau_{\text{conf}}$ -> `REQUEST_INVESTIGATION` (never executes)

## 10. How HITL Works
`hitl/review_manager.py` and `hitl/approval_manager.py` present every held/pending incident with full AI, risk, and Harness rationale. Operators (`analyst`, `senior_analyst`, `admin`) can `APPROVE`, `REJECT`, or `ESCALATE`. Duplicate decisions return `409 Conflict`, unauthorized roles return `403 Forbidden`, and rejected actions can never execute.

## 11. How the Database Works
All 11 tables in `smart_airport_security` are connected by foreign keys from `network_events` -> `threat_detections` -> `risk_assessments` -> `harness_decisions` -> `human_reviews` / `response_actions`, with `audit_logs` capturing every state transition.

## 12. How APIs Connect Frontend and Backend
`dashboard/api_client.py` sends authenticated REST calls (`Authorization: Bearer <token>`) to FastAPI (`http://127.0.0.1:8000`). Streamlit never accesses the database, ML models, or simulator directly.

## 13. How the Response Simulator Works
`simulator/response_simulator.py` accepts an `incident_id` and `authorization_token`, verifies against the database that `HarnessDecision.action_permitted == True` and `HumanReview.status == "APPROVED"` (if required), validates simulation-only action names, and logs a `SIMULATION_ONLY` record in `response_actions`.

## 14. How to Execute Experiments
Run:
```powershell
.\.venv\Scripts\python.exe experiments/run_experiments.py
```
This runs identical test scenarios across **Approach A (ML Only)**, **Approach B (ML + Fixed Rules)**, and **Approach C (ML + Risk-Adaptive Harness + HITL)** and outputs CSVs and PNG graphs under `reports/`.

## 15. How to Interpret Results
Compare `unsafe_autonomous_action_rate` (lower is safer), `human_review_rate` (operational workload), `decision_accuracy` (higher is better), and `false_escalation_rate`. Approach C minimizes unsafe autonomous actions on critical airport zones while avoiding blanket human escalation for benign/low-risk events.
