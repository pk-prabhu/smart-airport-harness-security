# Project Status Tracker

**Project:** Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports  
**Last Updated:** 2026-12-16

## Phase Progress

| Phase | Description | Status | Notes |
|---|---|---|---|
| Phase 1 | Requirements analysis & implementation plan | Completed | `docs/IMPLEMENTATION_PLAN.md` |
| Phase 2 | Folder structure & environment configuration | Completed | `.venv`, `requirements.txt`, `.env.example`, `.gitignore` |
| Phase 3 | Database ORM & JWT authentication | Completed | 11 tables in `backend/models/orm.py`, SQLite fallback verified, `bcrypt` + `PyJWT` |
| Phase 4 | Dataset loading, validation & preprocessing | Completed | `ml/dataset/`, `ml/preprocessing/pipeline.py` (leakage-free) |
| Phase 5 | ML training, persistence, evaluation & SHAP | Completed | Decision Tree, Random Forest, XGBoost + `shap.TreeExplainer` |
| Phase 6 | Independent Risk Assessment Engine | Completed | 5-factor formula in `harness/risk_engine.py` |
| Phase 7 | Risk-Adaptive Harness Policy Engine | Completed | 4 authority levels, token-gated `harness/policy_engine.py` |
| Phase 8 | Human-in-the-Loop (HITL) module | Completed | `hitl/review_manager.py`, `hitl/approval_manager.py` |
| Phase 9 | Isolated Response Simulator & Audit Logs | Completed | `SIMULATION_ONLY` guardrails + `audit_logs` |
| Phase 10 | FastAPI Backend Routers & Validation | Completed | 9 modular routers in `backend/api/`, Swagger `/docs` |
| Phase 11 | Streamlit SOC Dashboard | Completed | 12 dark-navy SOC pages in `dashboard/` |
| Phase 12 | End-to-End Integration | Completed | `backend/services/pipeline_service.py` + `run_project.py` |
| Phase 13 | Automated & Security Testing (Pytest) | Completed | `11 passed in 23.81s` (`pytest -v tests/`) |
| Phase 14 | Reproducible Experiments (A vs B vs C) | Completed | CSVs, PNG plots, & `EXPERIMENT_EVALUATION_REPORT.md` generated |
| Phase 15 | Full Documentation & IEEE Paper Draft | Completed | `README.md`, 8 docs in `docs/`, IEEE paper draft |

## Completion Checklist

- [x] All source files created
- [x] Dependencies installed (`.venv` with `pytest`, `shap`, `bcrypt`, `psycopg2-binary`, plus system packages)
- [x] Database connects (SQLite active automatically; PostgreSQL supported via `.env`)
- [x] Database tables created (all 11 tables initialized via `database/init_db.py`)
- [x] Dataset upload & scenario generation works (tested via FastAPI TestClient)
- [x] Preprocessing works (tested leakage-free split + `.joblib` persistence)
- [x] Model training works (Decision Tree, Random Forest, XGBoost verified)
- [x] Model saving and loading work (verified in `test_ml_and_dataset.py`)
- [x] Predictions work (verified with SHAP attributions)
- [x] Risk engine works (verified across LOW, MEDIUM, HIGH, UNCERTAIN)
- [x] Harness policies work (verified across all 4 authority levels)
- [x] HITL approval works (verified via `/api/hitl/{id}/approve`)
- [x] HITL rejection works (verified via `/api/hitl/{id}/reject`)
- [x] High-risk actions remain held (verified in `test_api_and_security.py`)
- [x] Unauthorized actions are prevented (forged tokens, viewer/analyst RBAC, duplicate approvals blocked)
- [x] Simulator works (`SIMULATION_ONLY` verified)
- [x] Audit logs work (DB persistence & CSV export verified)
- [x] Dashboard connects to backend (`dashboard/api_client.py` + `dashboard/app.py` wired to all FastAPI endpoints)
- [x] Tests execute (`11 passed` via `pytest -v tests/`)
- [x] Experimental results are generated (`reports/experiments/*.csv`, `reports/graphs/*.png`)
- [x] Documentation is complete (`README.md` + `docs/*.md`)
- [x] Windows execution instructions are verified (PowerShell commands & `run_project.py` provided)

## External User Steps Remaining (Optional / Local Data)
- Download genuine CIC-IDS2017 CSVs into `data/raw/` from https://www.unb.ca/cic/datasets/ids-2017.html and run `python experiments/run_experiments.py --dataset data/raw/<filename>.csv` for public-dataset evaluation.
- Install PostgreSQL locally if switching from the automatic SQLite fallback to PostgreSQL (`smart_airport_security`).
