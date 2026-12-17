# Viva Questions and Answers (65 Questions: Beginner to Advanced)

## Section A: Fundamentals & Project Concept (Q1–Q15)
1. **What is the title of your project?**  
   Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports.
2. **What problem does this project solve?**  
   Conventional AI intrusion detection systems either require manual triage for every alert (overloading analysts) or auto-execute responses blindly (risking catastrophic disruption to critical airport systems on false positives). Our framework dynamically adapts AI authority based on multi-factor operational risk.
3. **What is the core research question?**  
   How can an AI security system dynamically control its authority according to threat severity, prediction confidence, operational impact, permissions, and action reversibility?
4. **What is a cyber-physical system (CPS) in a smart airport?**  
   Interconnected digital and physical infrastructure such as ATC radar telemetry, runway lighting ICS, baggage handling PLCs, biometric access gates, flight displays, and passenger Wi-Fi.
5. **Why can't ML models directly execute mitigation actions in smart airports?**  
   Because even a 99% accurate classifier produces false positives at high packet volumes, and a false positive action (e.g., isolating an ATC or runway subsystem) carries severe physical safety and operational consequences.
6. **What is "Harness Engineering" in your project?**  
   Building a deterministic, policy-enforced software control layer (`harness/`) around the AI model that validates inputs, computes/consumes independent risk, checks permissions and reversibility, enforces human approval gates, and audits every decision.
7. **What is Human-in-the-Loop (HITL)?**  
   A governance pattern where medium-risk, high-risk, or uncertain AI recommendations are paused in a human review queue so authorized operators can Approve, Reject, or Escalate before any action runs.
8. **Does your simulator touch real airport networks or firewalls?**  
   No. `ResponseSimulator` runs strictly in `SIMULATION_ONLY` mode inside local SQL tables (`response_actions`) and blocks any forbidden real-infrastructure commands via `ActionValidator`.
9. **What are the four Harness Authority Levels?**  
   `LEVEL_1_LOW` (permit reversible low-impact simulation), `LEVEL_2_MEDIUM` (human review), `LEVEL_3_HIGH` (hold for senior authorization), and `UNCERTAIN` (block execution and request investigation).
10. **Why did you choose Python for the entire stack?**  
    Python integrates FastAPI, SQLAlchemy, Scikit-learn, XGBoost, SHAP, Pandas, Streamlit, and Pytest in one cohesive, reproducible ecosystem.
11. **Why FastAPI over Flask?**  
    FastAPI provides built-in Pydantic v2 schema validation, automatic Swagger/OpenAPI docs (`/docs`), dependency injection for JWT/RBAC, and high performance.
12. **Why Streamlit for the SOC frontend?**  
    It allows building a responsive, dark-navy interactive analytics dashboard with Plotly charts directly in Python while delegating all logic and security to FastAPI.
13. **Why PostgreSQL with SQLite fallback?**  
    PostgreSQL offers production-grade relational ACID guarantees and JSONB support (`smart_airport_security`), while automatic SQLite fallback ensures zero-configuration local execution on any Windows laptop.
14. **What is SQLAlchemy ORM?**  
    An Object-Relational Mapper allowing database tables (`backend/models/orm.py`) to be modeled cleanly as Python classes with foreign keys, constraints, and safe parameterized queries.
15. **What roles exist in your RBAC system?**  
    `viewer` (read-only), `analyst` (run pipeline, approve Level-2), `senior_analyst` (approve Level-3, update policies), and `admin` (full governance).

## Section B: Dataset & Machine Learning (Q16–Q32)
16. **Which public datasets does your framework support?**  
    CIC-IDS2017 (primary) and UNSW-NB15 (optional secondary), plus any compatible CSV flow dataset.
17. **Why do CIC-IDS2017 CSVs need header stripping and `Infinity` handling?**  
    CIC-IDS2017 headers contain leading spaces (e.g., `' Destination Port'`, `' Label'`), and flow rate columns (`Flow Bytes/s`) frequently contain `Infinity` or `NaN` on zero-duration flows.
18. **How do you prevent data leakage during preprocessing?**  
    `CybersecurityPreprocessor` splits the dataset into train and test sets *first*, then fits `SimpleImputer`, `OrdinalEncoder`, `StandardScaler`, `VarianceThreshold`, and `SelectKBest` strictly on `X_train` before transforming `X_test`.
19. **Which columns are excluded to prevent target or identifier leakage?**  
    `Flow ID`, `Source IP`, `Destination IP`, `Timestamp`, `id`, `is_synthetic`, `airport_zone`, and target labels (`Label`, `attack_cat`, `label`).
20. **Why support both stratified and temporal splitting?**  
    Stratified splitting preserves class proportions for imbalanced attack categories, while temporal splitting evaluates chronological generalization when timestamps exist.
21. **How are missing and infinite values handled?**  
    Infinite values (`+/-inf`) are converted to `NaN` and imputed using median imputation (numeric) or most-frequent imputation (categorical) fit on training data only.
22. **How does feature selection work?**  
    `VarianceThreshold(0.0)` removes constant features, followed by `SelectKBest(f_classif, k)` selecting the top informative features on the training fold.
23. **Which ML algorithms are implemented?**  
    Decision Tree (`DecisionTreeClassifier`), Random Forest (`RandomForestClassifier`), and XGBoost (`XGBClassifier`).
24. **Why include Decision Tree alongside Random Forest and XGBoost?**  
    Decision Tree serves as a fast interpretable baseline, Random Forest reduces variance via bagging, and XGBoost provides gradient-boosted accuracy.
25. **How is class imbalance handled?**  
    Dataset validation quantifies imbalance ratios, stratified splitting preserves minority class representation, and Decision Tree / Random Forest use `class_weight="balanced"`.
26. **What metrics are computed for ML evaluation?**  
    Accuracy, Precision, Recall, F1-score, False Positive Rate (FPR), ROC-AUC, confusion matrix, and per-class classification report.
27. **Why is False Positive Rate (FPR) critical in cybersecurity?**  
    High FPR causes alert fatigue in SOCs and risks disrupting legitimate airport operations if false alarms trigger containment.
28. **How are trained models persisted and loaded?**  
    Serialized as `ModelBundle` and `CybersecurityPreprocessor` `.joblib` files in `ml/saved_models/`, indexed in `model_versions`.
29. **How does SHAP explainability work in your system?**  
    `explain_single_prediction_shap()` uses `shap.TreeExplainer` to compute per-feature Shapley contributions explaining why an individual flow was classified as malicious or benign.
30. **What happens if SHAP encounters an unsupported estimator?**  
    It gracefully falls back to global `feature_importances_` with an explicit `method="FeatureImportanceFallback"` tag so predictions never crash.
31. **Are synthetic scenario records ever mixed with real CIC-IDS2017 records?**  
    No. Synthetic benchmark CSVs reside in `data/scenarios/` and carry `is_synthetic=True` in both CSV and `network_events`.
32. **Can your system output specific attack categories?**  
    Yes, when training data contains >= 2 malicious attack categories, `ModelBundle` trains an auxiliary `category_model` alongside the binary detector.

## Section C: Risk Engine & Harness Engineering (Q33–Q48)
33. **Write down the mathematical formula used by your Risk Engine.**  
    $R = \frac{w_S S + w_I I + w_P P + w_R (1 - R_{\text{rev}}) + w_U (1 - C)}{\sum w_k}$.
34. **Why is model confidence $C$ kept separate from threat severity $S$?**  
    A model can be 99% confident about a benign packet or low-severity port scan ($S$ low, $C$ high), or 45% confident about a critical ATC infiltration ($S$ high, $C$ low). Merging them obscures why a risk score is high.
35. **Why shouldn't an AI security system make decisions using confidence alone?**  
    High confidence on a critical asset (e.g., `ATC_Radar_Telemetry`) with an irreversible action still poses catastrophic operational risk if the model is wrong or drifting.
36. **What happens when prediction confidence drops below `min_confidence_threshold` (0.60)?**  
    The Risk Engine classifies it as `UNCERTAIN` and the Harness assigns `REQUEST_INVESTIGATION`, blocking autonomous execution regardless of how low the numeric risk score is.
37. **How does `operational_impact` reflect Smart Airport architecture?**  
    Critical CPS zones like `ATC_Radar_Telemetry` (0.95) and `Runway_Lighting_ICS` (0.92) carry much higher impact weights than `Terminal_WiFi` (0.25).
38. **What is action reversibility and how does it affect Harness authority?**  
    Reversibility $R_{\text{rev}} \in [0, 1]$ measures how easily an action can be undone (e.g., `GENERATE_ALERT` = 0.95 vs `ISOLATE_AIRPORT_SUBSYSTEM_SIM` = 0.25). Autonomous Level-1 execution requires $R_{\text{rev}} \ge 0.70$.
39. **Under what exact conditions does the Harness assign `LEVEL_1_LOW` (`PERMIT_SIMULATION`)?**  
    Confidence $\ge 0.60$, `risk_category == "LOW"` ($R < 0.35$), `auto_permitted == True`, operational impact $< 0.85$, and reversibility $\ge 0.70$.
40. **When does the Harness assign `LEVEL_3_HIGH` (`HOLD_FOR_AUTHORIZATION`)?**  
    When `risk_category == "HIGH"` ($R \ge 0.70$), OR `operational_impact >= 0.85`, OR `reversibility < 0.50`.
41. **How do you prevent policy logic from being scattered across files?**  
    All policy thresholds, zone impacts, and action rules are stored in `policy_versions` and evaluated exclusively inside `harness/`.
42. **How are policy updates audited?**  
    Updating thresholds creates a *new* row in `policy_versions` (`policy-vYYYYMMDDHHMMSS`), preserving historical versions linked to past `risk_assessments` and `harness_decisions`.
43. **How do you prove the Harness cannot be bypassed?**  
    `ResponseSimulator.execute_authorized_action()` requires a matching `authorization_token` from `HarnessDecision`, `action_permitted == True`, and `HumanReview.status == "APPROVED"` (if human approval is required). Verified by automated bypass tests in `tests/test_api_and_security.py`.
44. **What prevents someone from sending shell/firewall commands like `iptables` through the API?**  
    `ActionValidator` enforces a strict allowlist (`SAFE_SIMULATED_ACTIONS`) and rejects forbidden infrastructure keywords (`iptables`, `netsh`, `shutdown_runway`, etc.).
45. **How are duplicate HITL approvals prevented?**  
    Both programmatically (checking `HumanReview.status in {"APPROVED", "REJECTED"}` -> `409 Conflict`) and at the database level via `UniqueConstraint("harness_decision_id")` on `human_reviews`.
46. **What happens if a Tier-1 `analyst` tries to approve a `senior_analyst` incident?**  
    `PermissionChecker.user_can_authorize()` rejects it, logs `HITL_UNAUTHORIZED_ATTEMPT` in `audit_logs`, and returns `403 Forbidden`.
47. **What happens when an operator clicks `REJECT`?**  
    `HumanReview.status` becomes `REJECTED`, `HarnessDecision.action_permitted` stays `False`, and any attempt to execute the simulator returns `403 Forbidden`.
48. **What happens when an operator clicks `ESCALATE`?**  
    `HumanReview.status` becomes `ESCALATED`, `required_role` is elevated to `senior_analyst`/`admin`, and `action_permitted` remains `False` until that senior role decides.

## Section D: Backend, Security, Testing & Experiments (Q49–Q65)
49. **How does JWT authentication and logout invalidation work?**  
    `auth_service.py` issues HS256 JWTs containing a unique `jti` claim. On `/api/auth/logout`, the `jti` is recorded in `_REVOKED_JTIS` and persisted in `audit_logs`, so subsequent requests with that token return `401 Unauthorized`.
50. **How are passwords stored?**  
    Salted `bcrypt` hashes (12 rounds). Plaintext passwords are never stored or logged.
51. **Explain the foreign key chain across your 11 database tables.**  
    `network_events` -> `threat_detections` -> `risk_assessments` -> `harness_decisions` -> `human_reviews` (1:1) and `response_actions` (1:N), governed by `model_versions` / `model_metrics` and `policy_versions`, and audited in `audit_logs` linked to `users`.
52. **Why is `UniqueConstraint` used on `human_reviews.harness_decision_id`?**  
    To guarantee structurally at the DB schema level that one Harness decision cannot accumulate conflicting human review records.
53. **How do you test the FastAPI backend without polluting the production database?**  
    `tests/conftest.py` creates an isolated temporary SQLite database per test and overrides `get_db` via `app.dependency_overrides`.
54. **What are the three approaches compared in your experimental evaluation?**  
    Approach A (ML Detection Only), Approach B (ML + Fixed Confidence Rules), and Approach C (Proposed ML + Risk-Adaptive Harness + HITL).
55. **Why evaluate Approach A, B, and C on identical scenarios?**  
    Keeping the underlying ML predictions and scenario stream identical isolates the architectural effect of the Risk Engine and Harness Policy Engine.
56. **What is "Unsafe Autonomous Action Rate" and why is it central to your paper?**  
    The fraction of scenarios where the system executes an autonomous response that is either a false positive on benign traffic, below confidence threshold, non-auto-permitted/low-reversibility, or targeting a critical airport zone without human oversight.
57. **Why does Approach C outperform Approach A on safety?**  
    Approach A executes whenever ML predicts `MALICIOUS`, causing unsafe autonomous actions on critical zones and false positives; Approach C intercepts medium/high-risk and uncertain events via Harness authority gating.
58. **Why does Approach C outperform a naive fixed confidence threshold (Approach B)?**  
    Approach B ignores operational impact, permissions, and reversibility—so a 95% confident prediction on `ATC_Radar_Telemetry` still auto-executes unsafely in Approach B, whereas Approach C holds it at `LEVEL_3_HIGH`.
59. **What is False Escalation Rate?**  
    The proportion of truly benign flows that get escalated/routed to human review as medium/high risk.
60. **Why separate ML metrics from Harness metrics in your paper?**  
    ML metrics measure statistical classification accuracy; Harness metrics measure decision governance, safety, and human workload. Mixing them hides whether errors come from the classifier or the policy.
61. **What are the main limitations of your experiments?**  
    Absence of live airport ICS telemetry, reliance on CIC-IDS2017 / synthetic benchmark flows for evaluation, and simulated HITL review latency/accuracy constants in batch benchmarks.
62. **How can your project be evaluated on real CIC-IDS2017 CSVs?**  
    Download `MachineLearningCSV.zip` into `data/raw/` and pass `--dataset data/raw/<file>.csv` to `experiments/run_experiments.py` or upload via Streamlit.
63. **Why did you keep Computer Vision optional?**  
    Focusing first on network cybersecurity ML + Risk + Harness + HITL + Simulator guarantees a deeply tested, non-fragmented core system rather than an unfinished multimodal prototype.
64. **What happens if the database is temporarily unavailable or PostgreSQL is not installed?**  
    `backend/database.py` tests the PostgreSQL connection at startup and automatically falls back to SQLite when `AUTO_FALLBACK_TO_SQLITE=true`.
65. **How would you extend this framework for production deployment?**  
    Add mutual TLS between services, multi-person quorum for `LEVEL_3_HIGH` approvals, ICS protocol parsers (Modbus/ADS-B), and containerized cyber-range validation before any real network integration.
