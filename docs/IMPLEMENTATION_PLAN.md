# Implementation Plan — Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports

## Phase 1: Requirements Analysis & Architecture Confirmation

### 1.1 Research Objective & Problem Statement
- **Title:** Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports
- **Core Research Question:** How can an AI security system dynamically control its authority according to threat severity, prediction confidence, operational impact, permissions, and action reversibility?
- **Core Architectural Principle:** Strict separation between *Threat Detection (ML)*, *Risk Scoring*, *Authority Control (Harness Engine)*, *Human Authorization (HITL)*, and *Action Execution (Isolated Simulator)*. The ML model never triggers a response directly; the frontend never invokes the simulator directly; every action passes through the backend Harness Policy Engine and creates an immutable audit record.

### 1.2 Confirmed Technology Stack
- **Language:** Python 3.10+ (compatible with 3.11)
- **Backend API:** FastAPI + Uvicorn + Pydantic v2
- **Frontend SOC:** Streamlit + Plotly + Matplotlib
- **Database & ORM:** PostgreSQL (`smart_airport_security`) with automatic/configurable SQLite fallback (`sqlite:///./smart_airport_security.db`), managed via SQLAlchemy 2.0
- **ML & XAI:** Pandas, NumPy, Scikit-learn (Decision Tree, Random Forest), XGBoost, SHAP
- **Auth & Security:** PyJWT (HS256 JWT tokens) + secure salted password hashing (`bcrypt` with PBKDF2 fallback if needed)
- **Testing:** Pytest + FastAPI `TestClient`

### 1.3 Database Schema (11 Core Tables + Token Revocation Support)
1. `users` — operator accounts, roles (`admin`, `senior_analyst`, `analyst`, `viewer`), hashed passwords
2. `network_events` — ingested telemetry records (source/dest IP, ports, protocol, airport subsystem tag, raw/selected features, dataset source)
3. `threat_detections` — ML prediction outputs (predicted label, attack category, confidence, model version, top SHAP/feature explanations)
4. `risk_assessments` — independent risk calculations (severity, confidence, operational impact, permission level, reversibility score, composite risk score, risk category, factor breakdown JSON, policy version)
5. `harness_decisions` — authority level (`LEVEL_1_LOW`, `LEVEL_2_MEDIUM`, `LEVEL_3_HIGH`, `UNCERTAIN`), decision (`PERMIT_SIMULATION`, `REQUIRE_HUMAN_REVIEW`, `HOLD_FOR_AUTHORIZATION`, `REQUEST_INVESTIGATION`, `DENY`), policy version, rationale, execution gate token
6. `human_reviews` — HITL queue items & operator decisions (`PENDING`, `APPROVED`, `REJECTED`, `ESCALATED`), reviewer ID, timestamp, reason, unique constraint preventing duplicate final decisions
7. `response_actions` — isolated simulator actions (`GENERATE_ALERT`, `FLAG_ACTIVITY`, `RESTRICT_TEST_ACCOUNT`, `SIMULATE_BLOCKLIST`, `UPDATE_INCIDENT`), linked strictly to `harness_decisions` (and `human_reviews` when required)
8. `audit_logs` — chronological immutable-style audit trail of all auth, dataset, ML, risk, harness, HITL, and simulator events
9. `model_metrics` — evaluation metrics (accuracy, precision, recall, f1, fpr, roc_auc, confusion matrix JSON, dataset metadata)
10. `model_versions` — registered ML models, hyperparameters, artifact file paths, active flag
11. `policy_versions` — versioned Risk & Harness thresholds, weights, and action permission policies

*(Plus a lightweight `revoked_tokens` table or column-backed session tracking inside auth service so logout invalidation persists cleanly in SQL without breaking the 11 core domain tables.)*

### 1.4 Mathematical Formulation of Risk & Harness Authority
Let an incident have:
- Threat severity $S \in [0, 1]$ (mapped from predicted attack category & airport subsystem criticality)
- Model prediction confidence $C \in [0, 1]$ (from `predict_proba`)
- Operational impact $I \in [0, 1]$ (derived from target airport cyber-physical zone: e.g. Runway/ATC Telemetry > Baggage Handling/Access Control > Passenger Wi-Fi)
- Action permission deficit $P \in [0, 1]$ (0 = explicitly pre-authorized for automated simulation; 1 = requires elevated human authorization)
- Action irreversibility $R_{inv} = 1 - \text{reversibility} \in [0, 1]$ (0 = fully reversible alert/flag; 1 = disruptive/high-impact restriction)

Composite Risk Score:
$$R = w_S \cdot S + w_I \cdot I + w_P \cdot P + w_R \cdot R_{inv} + w_U \cdot (1 - C)$$
with $\sum w_k = 1$, default policy weights $(w_S=0.35, w_I=0.25, w_P=0.15, w_R=0.15, w_U=0.10)$.

Harness Authority Mapping:
- **UNCERTAIN** if $C < \tau_{\text{conf}}$ (default $\tau_{\text{conf}} = 0.60$) -> Do not execute; `REQUEST_INVESTIGATION`
- **LEVEL 1 (LOW RISK)** if $R < \tau_{\text{low}}$ (default $0.35$), action is explicitly permitted, and reversibility $\ge 0.70$ -> `PERMIT_SIMULATION`
- **LEVEL 2 (MEDIUM RISK)** if $\tau_{\text{low}} \le R < \tau_{\text{high}}$ (default $0.70$) -> `REQUIRE_HUMAN_REVIEW`
- **LEVEL 3 (HIGH RISK)** if $R \ge \tau_{\text{high}}$ or $I \ge 0.85$ or action lacks autonomous permission -> `HOLD_FOR_AUTHORIZATION`

### 1.5 Development Roadmap (Phases 1–15)
1. Phase 1–2: Plan, folder structure, environment config
2. Phase 3: Database ORM, initialization script, JWT auth
3. Phase 4: Dataset upload, validation, leakage-free preprocessing
4. Phase 5: ML training, persistence, evaluation, SHAP explainability
5. Phase 6–7: Risk Assessment Engine & Risk-Adaptive Harness Policy Engine
6. Phase 8–9: HITL approval workflow, isolated Response Simulator, Audit logging
7. Phase 10: Modular FastAPI backend routers & Swagger docs
8. Phase 11–12: Streamlit SOC Dashboard (12 pages, dark navy theme, live API integration)
9. Phase 13: Automated Pytest suite + Harness bypass security tests
10. Phase 14: Reproducible experimental evaluation (A vs B vs C) + CSVs + plots
11. Phase 15: Complete documentation suite & IEEE research paper draft
