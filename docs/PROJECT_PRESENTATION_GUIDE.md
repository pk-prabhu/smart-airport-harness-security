# Project Presentation Guide (Slide-by-Slide)

Recommended 12-slide structure for final-year B.Tech Project Reviews & Viva Defense:

1. **Slide 1 — Title & Team:** Project Title (*Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports*), Student/Guide details, Domain tags.
2. **Slide 2 — Problem Statement & Motivation:** Why Smart Airports (ATC telemetry, baggage PLCs, runway lighting, access biometrics, terminal Wi-Fi) cannot rely on blind AI auto-remediation due to false positives and high physical blast radius.
3. **Slide 3 — Research Gap & Research Question:** Existing IDS papers optimize F1-score, but rarely govern *when* an AI system should act vs defer to humans. State the core Research Question.
4. **Slide 4 — Proposed Architecture:** Show the end-to-end layered flow (Dataset -> Leakage-Free ML -> Risk Engine -> Harness Gate -> HITL Queue -> Isolated Simulator -> DB & SOC Dashboard). Emphasize strict separation of detection and authorization.
5. **Slide 5 — Dataset & Leakage-Free Preprocessing:** Explain CIC-IDS2017 / UNSW-NB15 schema handling, exclusion of Flow ID/IP/Timestamp, train-only fitting of imputer/SelectKBest/scaler, and class imbalance reporting.
6. **Slide 6 — Machine Learning & SHAP Explainability:** Compare Decision Tree, Random Forest, and XGBoost; show confusion matrix and local SHAP explanation bar chart.
7. **Slide 7 — Independent 5-Factor Risk Engine:** Present the mathematical formula $R = w_S S + w_I I + w_P P + w_R (1 - R_{\text{rev}}) + w_U (1 - C)$ and explain why confidence $C$ is separated from severity $S$.
8. **Slide 8 — Risk-Adaptive Harness Policy Engine:** Explain the 4 authority levels (`LEVEL_1_LOW`, `LEVEL_2_MEDIUM`, `LEVEL_3_HIGH`, `UNCERTAIN`) and security invariants (non-bypassable `authorization_token`, RBAC).
9. **Slide 9 — HITL Workflow & Isolated Simulator:** Show live screenshots/walkthrough of Approve/Reject/Escalate, duplicate prevention, and `SIMULATION_ONLY` safety boundary.
10. **Slide 10 — Database & Full-Stack Implementation:** Show the 11-table ER diagram, FastAPI Swagger UI, and Dark-Navy Streamlit SOC Dashboard.
11. **Slide 11 — Experimental Evaluation (A vs B vs C):** Present real tables & graphs comparing ML Only, ML + Fixed Rules, and Risk-Adaptive Harness + HITL (Unsafe Autonomous Action Rate, Decision Accuracy, Human Review Rate).
12. **Slide 12 — Testing, Limitations & Future Scope:** Summarize Pytest security/bypass test results, transparent limitations, and future work (multi-day CIC-IDS2017 drift, OT protocols, cyber-range).
