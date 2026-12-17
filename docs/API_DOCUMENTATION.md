# API Documentation — FastAPI Backend

Interactive Swagger UI is automatically served at `http://127.0.0.1:8000/docs` when the backend is running.

All protected endpoints require `Authorization: Bearer <jwt_token>`.

---

## 1. Health
- `GET /health` — Returns API status, active database backend (`sqlite` or `postgresql`), and `simulation_only_mode`.

## 2. Authentication (`/api/auth`)
- `POST /api/auth/register` — Register a new operator (`username`, `email`, `full_name`, `password`, `role`).
- `POST /api/auth/login` — Authenticate credentials and receive JWT `access_token`.
- `POST /api/auth/logout` — Revoke current JWT token (`jti`) in `audit_logs`.
- `GET /api/auth/me` — Return current authenticated operator profile.

## 3. Dataset Management (`/api/dataset`)
- `GET /api/dataset/list` — List CSV files in `data/raw/` and `data/scenarios/`.
- `POST /api/dataset/upload` — Multipart CSV upload to `data/raw/` + validation report.
- `POST /api/dataset/generate-synthetic-scenarios` — Generate explicitly labeled synthetic scenarios in `data/scenarios/`.
- `POST /api/dataset/validate` — Run schema, missing/inf/duplicate, leakage, and imbalance checks.
- `GET /api/dataset/preview` — Preview sample rows.
- `GET /api/dataset/stats` — Summary statistics and validation report.

## 4. Machine Learning (`/api/ml`)
- `POST /api/ml/train` — Train `decision_tree`, `random_forest`, or `xgboost` with leakage-free split & preprocessing.
- `GET /api/ml/models` — List registered `model_versions` and metrics.
- `POST /api/ml/load/{version_tag}` — Activate a saved model version.
- `GET /api/ml/compare` — Compare metrics across trained models.
- `POST /api/ml/predict` — Process one event through **ML -> Risk -> Harness -> HITL / Level-1 Simulator**.
- `POST /api/ml/batch-predict` — Process a bounded batch of CSV rows through the pipeline.

## 5. Risk Assessment (`/api/risk`)
- `POST /api/risk/calculate` — Standalone 5-factor risk calculation under active policy.
- `GET /api/risk/history` — Historical stored `risk_assessments`.
- `GET /api/risk/policies` — List `policy_versions`.

## 6. Harness Policy Engine (`/api/harness`)
- `POST /api/harness/evaluate` — Dry-run Harness authorization evaluation.
- `GET /api/harness/permissions` — Check action safety, auto-permission, and current user role authorization.
- `GET /api/harness/decisions` — Retrieve `harness_decisions`.
- `POST /api/harness/policy/update` — Create and activate a new `policy_versions` threshold configuration (`senior_analyst`+).

## 7. Human-in-the-Loop (`/api/hitl`)
- `GET /api/hitl/pending` — Retrieve pending/escalated/completed review queue with full incident context.
- `POST /api/hitl/{incident_id}/approve` — Approve action and unlock Harness execution token.
- `POST /api/hitl/{incident_id}/reject` — Permanently reject action (simulator stays blocked).
- `POST /api/hitl/{incident_id}/escalate` — Escalate to `senior_analyst` or `admin` while keeping held.

## 8. Response Simulator (`/api/simulator`)
- `POST /api/simulator/execute` — Execute simulated action **only** with valid `incident_id` and permitted `authorization_token`.
- `GET /api/simulator/history` — Retrieve executed `response_actions`.

## 9. Audit & Dashboard (`/api/audit`, `/api/dashboard`)
- `GET /api/audit/logs` — Filtered chronological audit logs.
- `GET /api/audit/incidents` — End-to-end joined incident trace.
- `GET /api/audit/export/csv` — Download audit logs as CSV.
- `GET /api/dashboard/overview` — Live SOC overview metrics and chart aggregations.
