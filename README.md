# Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports

A complete, research-oriented final-year engineering project implementing an end-to-end **Threat Detection -> Multi-Factor Risk Assessment -> Risk-Adaptive Harness Policy Engine -> Human-in-the-Loop (HITL) Approval -> Isolated Response Simulator -> PostgreSQL/SQLite Audit Ledger** pipeline.

---

## 1. Core Research Architecture

```text
Cybersecurity Dataset (CIC-IDS2017 / UNSW-NB15 / Synthetic Scenarios)
        |
        v
Data Loading & Validation
        |
        v
Leakage-Free Preprocessing (Train/Test Split -> Impute -> Encode -> SelectKBest -> Scale)
        |
        v
ML Threat Detection (Decision Tree / Random Forest / XGBoost + SHAP)
        |
        v
Prediction + Confidence
        |
        v
Independent Risk Assessment Engine (Severity, Confidence, Impact, Permissions, Reversibility)
        |
        v
Risk-Adaptive Harness Policy Engine (Non-Bypassable Authority Gate)
        |
        +-----------------------+-----------------------+-----------------------+
        |                       |                       |                       |
   LEVEL_1_LOW             LEVEL_2_MEDIUM          LEVEL_3_HIGH             UNCERTAIN
 (Permit Reversible      (Human Operator          (Hold Until Senior      (Block Execution,
  Simulation)             Review Queue)            Authorization)          Request Investigation)
        |                       |                       |                       |
        +-----------------------+-----------------------+-----------------------+
                                |
                                v
                  Isolated Response Simulator (SIMULATION_ONLY)
                                |
                                v
                  PostgreSQL / SQLite Database (11 Tables)
                                |
                                v
                  Streamlit SOC Dashboard & Audit Export
```

**Strict Safety Invariant:** The ML model never triggers a response directly. The Streamlit frontend never calls the simulator directly without an authenticated, Harness-issued (and HITL-approved where required) authorization token. No real airport networks, firewalls, ATC, or ICS hardware are ever connected.

---

## 2. Technology Stack

- **Language:** Python 3.10 / 3.11
- **Backend:** FastAPI + Uvicorn + Pydantic v2
- **Frontend:** Streamlit + Plotly + Matplotlib
- **Database & ORM:** PostgreSQL (`smart_airport_security`) with automatic SQLite fallback + SQLAlchemy 2.0
- **Machine Learning & XAI:** Pandas, NumPy, Scikit-learn (Decision Tree, Random Forest), XGBoost, SHAP
- **Authentication:** JWT (`PyJWT` HS256) + salted `bcrypt` password hashing + logout token revocation
- **Testing:** Pytest + FastAPI `TestClient`

---

## 3. Windows PowerShell Installation & Setup Guide

### Step 1: Verify Python & VS Code
```powershell
python --version
git --version
```
*(Recommended: Python 3.10 or 3.11 from python.org with "Add Python to PATH" checked.)*

### Step 2: Create and Activate Virtual Environment
In **PowerShell**:
```powershell
cd C:\Harness_Ieee
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
*(If PowerShell blocks script execution, run once: `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`)*

In **Command Prompt (`cmd.exe`)**:
```bat
cd C:\Harness_Ieee
python -m venv .venv
.\.venv\Scripts\activate.bat
```

### Step 3: Install Dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4: Configure Environment Variables (`.env`)
Copy `.env.example` to `.env`:
```powershell
Copy-Item .env.example .env
```
- **SQLite Fallback (Zero-config local run, enabled by default):**
  ```env
  DATABASE_URL=sqlite:///./smart_airport_security.db
  AUTO_FALLBACK_TO_SQLITE=true
  ```
- **PostgreSQL Setup (Optional Production-Style Local DB):**
  1. Install PostgreSQL for Windows from https://www.postgresql.org/download/windows/
  2. Open `psql` or pgAdmin and create the database:
     ```sql
     CREATE DATABASE smart_airport_security;
     ```
  3. Update `.env`:
     ```env
     DATABASE_URL=postgresql+psycopg2://postgres:YOUR_PASSWORD@localhost:5432/smart_airport_security
     AUTO_FALLBACK_TO_SQLITE=true
     ```

### Step 5: Dataset Setup
- **Primary Dataset (CIC-IDS2017):**
  1. Download `MachineLearningCSV.zip` from https://www.unb.ca/cic/datasets/ids-2017.html
  2. Extract CSVs (e.g., `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`) into `data/raw/`.
- **Optional Secondary Dataset (UNSW-NB15):**
  1. Download CSVs from https://research.unsw.edu.au/projects/unsw-nb15-dataset
  2. Place them into `data/raw/`.
- **Immediate Local Testing (Synthetic Benchmark Scenarios):**
  You can generate explicitly labeled synthetic scenarios (`is_synthetic=True`) inside `data/scenarios/` directly from the Dashboard ("Dataset Management") or by running `python experiments/run_experiments.py`.

### Step 6: Initialize Database
```powershell
python database/init_db.py
```
Seeded demo operator accounts:
- `admin` / `Admin@123` (`admin`)
- `senior_ops` / `Senior@123` (`senior_analyst`)
- `analyst1` / `Analyst@123` (`analyst`)
- `viewer1` / `Viewer@123` (`viewer`)

---

## 4. Running the Application on Windows

### Option A: Single-Command Launcher
```powershell
python run_project.py
```

### Option B: Separate Terminals (Recommended for Development & Demo)
**Terminal 1 — FastAPI Backend + Swagger UI (`http://127.0.0.1:8000/docs`):**
```powershell
.\.venv\Scripts\Activate.ps1
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 — Streamlit SOC Dashboard (`http://127.0.0.1:8501`):**
```powershell
.\.venv\Scripts\Activate.ps1
streamlit run dashboard/app.py --server.port 8501
```

---

## 5. Model Training, Testing, and Experiments

### Run Automated & Security Tests
```powershell
pytest -v tests/
```

### Run Reproducible Experiments (Approach A vs B vs C)
Default (synthetic benchmark scenarios):
```powershell
python experiments/run_experiments.py
```
With downloaded CIC-IDS2017 CSV:
```powershell
python experiments/run_experiments.py --dataset data/raw/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --max-rows 20000
```
Outputs are saved under `reports/experiments/`, `reports/metrics/`, and `reports/graphs/`.

---

## 6. Troubleshooting

1. **PostgreSQL connection refused:** Ensure PostgreSQL Windows service is running, or keep `AUTO_FALLBACK_TO_SQLITE=true` in `.env` to fall back automatically to SQLite.
2. **Backend API Offline badge in Streamlit:** Confirm `uvicorn backend.main:app --host 127.0.0.1 --port 8000` is running before interacting with dashboard pages.
3. **No trained model error during prediction:** Open **11. Model Evaluation** in Streamlit and train a model (Decision Tree, Random Forest, or XGBoost) first.
4. **PowerShell execution policy error:** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
