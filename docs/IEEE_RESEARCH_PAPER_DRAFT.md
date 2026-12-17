# Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports

*(IEEE-Style Research Paper Draft — Based on Actual Implementation & Verified Benchmark Outputs)*

> **Author Note:** All architectural details, mathematical formulations, and benchmark metrics in Section VIII are directly generated from the implemented codebase and `reports/experiments/EXPERIMENT_EVALUATION_REPORT.md` (`random_seed=42`). Benchmark experiments currently reflect the synthetic CIC-IDS2017-schema scenario stream (`is_synthetic=True`, $N=300$ test scenarios from 1,500 total flows). Sections marked `[PENDING PUBLIC DATASET RUN]` indicate where empirical metrics from downloaded public CIC-IDS2017 / UNSW-NB15 CSV files should be inserted prior to submission.

---

## Abstract
Modern smart airports integrate enterprise IT networks with safety-critical cyber-physical infrastructure, including Air Traffic Control (ATC) radar telemetry, runway lighting Industrial Control Systems (ICS), baggage handling Programmable Logic Controllers (PLCs), and biometric access gates. While machine learning (ML) intrusion detection systems achieve high classification accuracy on benchmark network flow datasets, coupling ML predictions directly to autonomous mitigation creates unacceptable operational risk when false positives or low-confidence detections occur in high-consequence airport zones. Conversely, routing every alert to human operators causes alert fatigue and delays benign or low-risk containment. This paper presents a **Risk-Adaptive Human-in-the-Loop (HITL) AI Security Framework** built around an independent, non-bypassable **Harness Policy Engine**. The proposed system strictly separates threat detection (`Decision Tree`, `Random Forest`, `XGBoost` with SHAP explanations) from multi-factor risk assessment and action authorization. An independent Risk Engine evaluates threat severity, prediction confidence, airport zone operational impact, action permission deficit, and action reversibility to map proposed actions across four authority tiers (`LEVEL_1_LOW`, `LEVEL_2_MEDIUM`, `LEVEL_3_HIGH`, and `UNCERTAIN`). Implemented as a full-stack FastAPI, SQLAlchemy (PostgreSQL/SQLite), and Streamlit Security Operations Center (SOC) platform with an isolated simulation sandbox, the framework is evaluated across three comparable architectures on identical scenarios. On a 300-scenario synthetic CIC-IDS2017-schema benchmark, the proposed Risk-Adaptive Harness + HITL architecture reduced the unsafe autonomous action rate from **0.3900** (ML Detection Only) and **0.3800** (ML + Fixed Confidence Rules) down to **0.0033**, while maintaining **0.9800** decision accuracy and **0.0000** false escalation rate at a selective human-review rate of **0.4600**.

---

## I. Introduction
Smart airports represent complex Cyber-Physical Systems (CPS) where passenger-facing IT services (Terminal Wi-Fi, Flight Information Displays) coexist alongside operational technology (OT) and safety-critical aviation subsystems (Runway Lighting ICS, Baggage Handling PLCs, Access Control Biometrics, and ATC Radar Telemetry). Cyber intrusions targeting these environments—such as Distributed Denial of Service (DDoS), port reconnaissance, brute-force credential attacks, and lateral infiltration—threaten both data confidentiality and physical flight safety.

Traditional Security Operations Centers (SOCs) struggle with two extremes of AI automation:
1. **Unconstrained Autonomous Response:** Executing containment actions (such as host isolation or account restriction) solely from an ML classifier's `MALICIOUS` prediction risks severe operational disruption whenever false positives or domain shifts occur in critical airport subsystems.
2. **Static Alerting / Blanket Manual Review:** Requiring human review for every flagged flow overwhelms SOC analysts and delays safe, reversible triage on low-impact zones.

### Research Question & Hypothesis
- **Research Question:** *How can an AI security system dynamically control its authority according to threat severity, prediction confidence, operational impact, permissions, and action reversibility?*
- **Hypothesis:** Decoupling ML threat detection from action execution through an independent multi-factor Risk Assessment Engine and a non-bypassable Risk-Adaptive Harness Policy Engine significantly reduces unsafe autonomous actions compared to ML-only and fixed-confidence baselines, while bounding human review workload to medium-, high-, and uncertain-risk incidents.

### Key Contributions
1. **Strict Separation of Detection and Authorization:** A modular software architecture where ML detectors produce classifications, confidence scores, and SHAP attributions without possessing execution privileges.
2. **Five-Factor Risk-Adaptive Harness:** A configurable, versioned policy engine that separates model confidence from threat severity and incorporates cyber-physical operational impact, action permissions, and reversibility.
3. **Full-Stack Auditable HITL & Isolated Simulator:** A production-style FastAPI + PostgreSQL/SQLite + Streamlit SOC implementation featuring RBAC-enforced operator approvals (`APPROVE`, `REJECT`, `ESCALATE`), duplicate-decision prevention, cryptographic authorization token gating, and a strictly local `SIMULATION_ONLY` response engine.
4. **Reproducible Comparative Evaluation:** Empirical comparison across ML-Only, ML + Fixed Rules, and Risk-Adaptive Harness + HITL on identical scenarios, supported by automated Pytest security bypass tests.

---

## II. Related Work
Machine learning intrusion detection has been extensively studied using benchmark flow datasets such as **CIC-IDS2017** (Sharafaldin et al., 2018) and **UNSW-NB15** (Moustafa & Slay, 2015). Tree-based ensemble methods—particularly **Random Forest** (Breiman, 2001) and **XGBoost** (Chen & Guestrin, 2016)—consistently demonstrate strong tabular classification performance on network flow statistics. To improve analyst trust in black-box detectors, **SHAP (SHapley Additive exPlanations)** (Lundberg & Lee, 2017) has been widely adopted to attribute individual flow predictions to underlying packet and duration features.

In parallel, cybersecurity governance standards such as the **NIST AI Risk Management Framework (AI RMF)** and **NIST SP 800-82** (Guide to Operational Technology Security) emphasize human oversight, least privilege, and operational safety in cyber-physical infrastructure. However, most academic IDS prototypes evaluate statistical classification metrics (`Accuracy`, `F1-score`, `ROC-AUC`) in isolation and lack a formal software *Harness* governing how detection outputs translate into bounded, reversible, role-authorized response actions.

---

## III. Research Gap
Three specific gaps motivate this work:
1. **Conflation of Confidence and Operational Risk:** Existing automated response rules often threshold solely on ML `predict_proba` confidence. High classifier confidence does not imply low operational blast radius when targeting critical airport ICS/OT zones.
2. **Absence of Reversibility & Permission Awareness:** Static decision rules treat passive logging/alerting identically to disruptive subsystem isolation or account restriction.
3. **Lack of Non-Bypassable Architecture:** Many research prototypes embed rule checks inside frontend scripts rather than enforcing backend policy tokens, leaving execution paths vulnerable to unauthorized or duplicate invocations.

---

## IV. Proposed Methodology

### A. Leakage-Free Data Preprocessing
For any input dataset $D$ (CIC-IDS2017, UNSW-NB15, or benchmark scenario CSV), identifier and leakage-prone attributes (`Flow ID`, `Source IP`, `Destination IP`, `Timestamp`) and target columns (`Label`, `attack_cat`) are excluded from features. Exact duplicate rows are removed and $\pm\infty$ entries are converted to `NaN`. Crucially, the dataset is partitioned into training and test subsets (`stratified` or `temporal`) **prior** to fitting median/mode imputers, ordinal categorical encoders, `VarianceThreshold`, `SelectKBest` ($f$-classif), and `StandardScaler` on $X_{\text{train}}$ alone.

### B. Mathematical Formulation of Risk & Authority
Let an incident $i$ produce ML predicted class $\hat{y}_i \in \{\text{BENIGN}, \text{MALICIOUS}\}$, attack category $a_i$, prediction confidence $C_i \in [0, 1]$, target airport zone $z_i$, and recommended action $u_i$. The independent Risk Assessment Engine evaluates:
- **Threat Severity ($S_i \in [0,1]$):** Mapped from $(\hat{y}_i, a_i)$ independently of $C_i$ (e.g., `BENIGN` = 0.05, `PortScan` = 0.45, `FTP-Patator` = 0.65, `DDoS` = 0.85, `Infiltration` = 0.94).
- **Operational Impact ($I_i \in [0,1]$):** Derived from zone criticality (`ATC_Radar_Telemetry` = 0.95, `Runway_Lighting_ICS` = 0.92, `Baggage_Handling_PLC` = 0.80, `Access_Control_Biometrics` = 0.78, `Flight_Info_Display` = 0.55, `Corporate_Operations` = 0.45, `Terminal_WiFi` = 0.25).
- **Action Permission Deficit ($P_i \in [0,1]$):** Policy-defined deficit (0.00–0.10 for pre-authorized passive/alert actions; 0.55–0.95 for restrictive actions).
- **Action Irreversibility ($1 - R_{\text{rev}}(u_i) \in [0,1]$):** Complement of reversibility rating $R_{\text{rev}} \in [0,1]$.
- **Model Uncertainty ($1 - C_i \in [0,1]$):** Penalizes low-confidence predictions.

The composite risk score is computed as:
$$R_i = \frac{w_S S_i + w_I I_i + w_P P_i + w_R (1 - R_{\text{rev}}(u_i)) + w_U (1 - C_i)}{w_S + w_I + w_P + w_R + w_U}$$
with default policy weights $(w_S=0.35, w_I=0.25, w_P=0.15, w_R=0.15, w_U=0.10)$.

The Risk-Adaptive Harness maps $(R_i, C_i, I_i, u_i)$ to four deterministic authority states:
1. **`UNCERTAIN` (`REQUEST_INVESTIGATION`):** If $C_i < \tau_{\text{conf}}$ ($\tau_{\text{conf}} = 0.60$). Autonomous execution is strictly blocked.
2. **`LEVEL_3_HIGH` (`HOLD_FOR_AUTHORIZATION`):** If $R_i \ge \tau_{\text{high}}$ ($0.70$), OR $I_i \ge 0.85$, OR $R_{\text{rev}}(u_i) < 0.50$. Held until explicit `senior_analyst` or `admin` approval.
3. **`LEVEL_2_MEDIUM` (`REQUIRE_HUMAN_REVIEW`):** If $\tau_{\text{low}} \le R_i < \tau_{\text{high}}$ ($0.35 \le R_i < 0.70$), OR action lacks `auto_permitted`, OR $R_{\text{rev}}(u_i) < 0.70$. Routed to the operator review queue.
4. **`LEVEL_1_LOW` (`PERMIT_SIMULATION`):** Otherwise, when low risk, high confidence, explicitly auto-permitted, and highly reversible ($R_{\text{rev}} \ge 0.70$).

---

## V. System Architecture
The implemented software enforces a layered control flow:
`NetworkEvent` $\rightarrow$ `ThreatDetection` (ML + SHAP) $\rightarrow$ `RiskAssessment` $\rightarrow$ `HarnessDecision` (mints single-use `authorization_token`) $\rightarrow$ `HumanReview` (when required) $\rightarrow$ `ResponseSimulator` (`SIMULATION_ONLY`) $\rightarrow$ `AuditLog`.

Three structural invariants prevent Harness bypass:
1. `ActionValidator` restricts actions to a safe local catalog and rejects infrastructure command keywords.
2. `ResponseSimulator` verifies both `HarnessDecision.action_permitted == True` and `HumanReview.status == "APPROVED"` (for human-gated tiers) with matching `authorization_token`.
3. `HumanReview` enforces a database-level `UniqueConstraint` on `harness_decision_id` plus RBAC role checks (`PermissionChecker`), returning `409 Conflict` on duplicate decisions and `403 Forbidden` on unauthorized roles.

---

## VI. Implementation
The framework is implemented in Python 3.10+ across modular packages:
- **Backend (`backend/`):** FastAPI application with 9 API routers (`/api/auth`, `/api/dataset`, `/api/ml`, `/api/risk`, `/api/harness`, `/api/hitl`, `/api/simulator`, `/api/audit`, `/api/dashboard`), Pydantic v2 schemas, JWT HS256 authentication with `jti` revocation, and SQLAlchemy 2.0 ORM across 11 relational tables (`smart_airport_security`).
- **ML & XAI (`ml/`):** Scikit-learn (`DecisionTreeClassifier`, `RandomForestClassifier`), `XGBClassifier`, `shap.TreeExplainer`, and `joblib` artifact persistence.
- **Harness & HITL (`harness/`, `hitl/`, `simulator/`):** Independent policy, risk, permission, approval, and simulation modules.
- **SOC Dashboard (`dashboard/`):** 12-page dark-navy Streamlit interface backed exclusively by authenticated REST calls.

---

## VII. Experimental Setup
Experiments (`experiments/run_experiments.py`, `seed=42`) evaluate three architectures under **identical** ML predictions, feature pipelines, and scenario streams ($N = 300$ test scenarios drawn from a 1,500-flow CIC-IDS2017-schema benchmark dataset, 80/20 stratified split):
- **Approach A (ML Detection Only):** Every `MALICIOUS` prediction immediately triggers the proposed containment action without risk or human checks.
- **Approach B (ML + Fixed Decision Rules):** Static confidence threshold ($C_i \ge 0.80$ auto-executes; $C_i < 0.80$ requests human review), ignoring zone impact, permissions, and reversibility.
- **Approach C (Proposed ML + Risk-Adaptive Harness + HITL):** Full 5-factor risk scoring, 4-level Harness authority gating, and simulated HITL verification (`450 ms` modeled triage constant, `0.96` simulated operator accuracy).

> **[PENDING PUBLIC DATASET RUN]:** To incorporate genuine public CIC-IDS2017 / UNSW-NB15 empirical tables alongside this synthetic scenario benchmark, download `MachineLearningCSV.zip` into `data/raw/` and execute `python experiments/run_experiments.py --dataset data/raw/<csv_file>.csv`.

---

## VIII. Results and Discussion

### A. ML Classification Performance (Separated from Policy)
Table I summarizes genuine test-set metrics from `reports/experiments/ml_classification_comparison.csv` on the 300-flow synthetic test split:

| Algorithm | Accuracy | Precision | Recall | F1-Score | FPR | ROC-AUC | Train Time (s) | Inference (ms/sample) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Decision Tree | 0.9967 | 0.9926 | 1.0000 | 0.9963 | 0.0061 | 0.9969 | 0.0295 | 0.1327 |
| Random Forest | 0.9967 | 0.9926 | 1.0000 | 0.9963 | 0.0061 | 0.9999 | 0.7191 | 1.4361 |
| XGBoost | 0.9933 | 0.9926 | 0.9926 | 0.9926 | 0.0061 | 0.9999 | 0.3731 | 0.1923 |

*(Insert `[PENDING PUBLIC DATASET RUN]` table here after running on raw CIC-IDS2017 / UNSW-NB15 CSVs.)*

### B. Architecture Comparison (Approach A vs B vs C)
Using the identical Random Forest detector (`Precision=0.9926`, `Recall=1.0000`, `FPR=0.0061`) across all 300 scenarios (`reports/experiments/architecture_comparison.csv`):

| Architecture | Unsafe Autonomous Action Rate | Human-Review Rate | Decision Accuracy | Mean Response Time (ms) | False Escalation Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| A: ML Detection Only | 0.3900 | 0.0000 | 0.6100 | 1.20 | 0.0000 |
| B: ML + Fixed Rules ($C \ge 0.80$) | 0.3800 | 0.0100 | 0.6200 | 6.30 | 0.0000 |
| **C: Risk-Adaptive Harness + HITL** | **0.0033** | **0.4600** | **0.9800** | **210.10** | **0.0000** |

**Key Findings:**
1. **Why High ML Accuracy Alone Is Insufficient:** Even with `F1 = 0.9963`, Approach A produced a **39.0%** unsafe autonomous action rate because high-confidence attack detections on critical airport subsystems (`ATC_Radar_Telemetry`, `Runway_Lighting_ICS`, `Baggage_Handling_PLC`) and non-auto-permitted actions executed without human oversight.
2. **Failure of Fixed Confidence Thresholds (Approach B):** Thresholding solely on confidence ($C \ge 0.80$) reduced unsafe autonomous actions by only 1 percentage point (`0.39` $\rightarrow$ `0.38`), because classifiers are frequently >95% confident even when operating on high-impact CPS zones.
3. **Effectiveness of the Risk-Adaptive Harness (Approach C):** The proposed Harness lowered the unsafe autonomous action rate by **99.15%** relative to Approach A (`0.3900` $\rightarrow$ `0.0033`, corresponding to a single low-impact false positive on `Terminal_WiFi`), boosted decision accuracy from `0.6100` to `0.9800`, and avoided false escalations (`0.0000`) while selectively routing `46.0%` of incidents (`92` `LEVEL_2_MEDIUM`, `46` `LEVEL_3_HIGH`) to human review and permitting `54.0%` (`162` `LEVEL_1_LOW`) safe low-risk logging/simulation automatically.

### C. Security Verification
Automated Pytest security tests (`tests/test_api_and_security.py`, `11/11` passing) verified that forged authorization tokens, direct simulator calls on held `LEVEL_3_HIGH` incidents, unauthorized approvals by `viewer` or Tier-1 `analyst` roles, duplicate HITL approvals (`409 Conflict`), and post-rejection execution attempts are all deterministically blocked.

---

## IX. Conclusion
This paper presented a Risk-Adaptive Human-in-the-Loop AI Security Framework that bridges statistical intrusion detection and operational cyber-physical safety in smart airports. By decoupling ML detection from action authorization via an independent 5-factor Risk Engine and non-bypassable Harness Policy Engine, the system prevents catastrophic autonomous actions on critical airport zones without burdening SOC analysts with benign traffic.

---

## X. Future Scope
Future extensions include: (1) multi-day temporal cross-evaluation on full public CIC-IDS2017 and UNSW-NB15 traces; (2) protocol-specific OT/ICS feature extractors (Modbus/TCP, ADS-B); (3) multi-operator quorum approvals for critical Level-3 isolations; (4) adaptive policy threshold tuning from operator feedback; and (5) integration with a containerized cyber-range and optional computer-vision physical security feeds.

---

## References
> *Note: Verify exact bibliographic formatting (volume/pages/DOI) in your university LaTeX/Word reference manager prior to submission.*

1. I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," in *Proc. 4th International Conference on Information Systems Security and Privacy (ICISSP)*, 2018.
2. N. Moustafa and J. Slay, "UNSW-NB15: A comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)," in *Military Communications and Information Systems Conference (MilCIS)*, 2015.
3. L. Breiman, "Random Forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001.
4. T. Chen and C. Guestrin, "XGBoost: A Scalable Tree Boosting System," in *Proc. 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining*, 2016.
5. S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," in *Advances in Neural Information Processing Systems (NeurIPS)*, 2017.
6. National Institute of Standards and Technology (NIST), *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, NIST AI 100-1, 2023.
7. National Institute of Standards and Technology (NIST), *Guide to Operational Technology (OT) Security*, NIST Special Publication 800-82 Rev. 3, 2023.
