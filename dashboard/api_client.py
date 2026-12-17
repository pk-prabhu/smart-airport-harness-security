"""HTTP client connecting Streamlit SOC Dashboard to FastAPI Backend."""

import os
from typing import Any, Dict, Optional
import requests


DEFAULT_API_URL = "http://127.0.0.1:8000"


def resolve_backend_url() -> str:
    """Resolve FastAPI backend URL from env var, Streamlit secrets, or local default."""
    env_url = os.getenv("BACKEND_API_URL")
    if env_url:
        return env_url.strip().rstrip("/")
    try:
        import streamlit as st
        secret_url = st.secrets.get("BACKEND_API_URL")
        if secret_url:
            return str(secret_url).strip().rstrip("/")
    except Exception:
        pass
    return DEFAULT_API_URL


class SOCApiClient:
    """Wrapper for authenticated FastAPI backend calls."""

    def __init__(self, base_url: Optional[str] = None, token: Optional[str] = None):
        self.base_url = (base_url or resolve_backend_url()).rstrip("/")
        self.token = token

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _handle(self, resp: requests.Response) -> Any:
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise RuntimeError(f"API Error ({resp.status_code}): {detail}")
        ct = resp.headers.get("content-type", "")
        if "application/json" in ct:
            return resp.json()
        return resp.text

    def health(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/health", timeout=10))

    def login(self, username: str, password: str) -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/auth/login",
                json={"username": username, "password": password},
                timeout=15,
            )
        )

    def register(self, username: str, email: str, full_name: str, password: str, role: str) -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/auth/register",
                json={
                    "username": username,
                    "email": email,
                    "full_name": full_name,
                    "password": password,
                    "role": role,
                },
                timeout=15,
            )
        )

    def logout(self) -> Dict[str, Any]:
        return self._handle(requests.post(f"{self.base_url}/api/auth/logout", headers=self._headers(), timeout=10))

    def me(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/api/auth/me", headers=self._headers(), timeout=10))

    def get_overview(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/api/dashboard/overview", headers=self._headers(), timeout=15))

    def list_datasets(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/api/dataset/list", headers=self._headers(), timeout=15))

    def upload_csv(self, filename: str, content: bytes) -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/dataset/upload",
                headers=self._headers(),
                files={"file": (filename, content, "text/csv")},
                timeout=60,
            )
        )

    def generate_synthetic(self, n_samples: int, seed: int, filename: str) -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/dataset/generate-synthetic-scenarios",
                headers=self._headers(),
                json={"n_samples": n_samples, "seed": seed, "filename": filename},
                timeout=30,
            )
        )

    def validate_dataset(self, file_path: str, max_rows: Optional[int] = 50000) -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/dataset/validate",
                headers=self._headers(),
                json={"file_path": file_path, "max_rows": max_rows},
                timeout=60,
            )
        )

    def preview_dataset(self, file_path: str, rows: int = 20) -> Dict[str, Any]:
        return self._handle(
            requests.get(
                f"{self.base_url}/api/dataset/preview",
                headers=self._headers(),
                params={"file_path": file_path, "rows": rows},
                timeout=30,
            )
        )

    def dataset_stats(self, file_path: str) -> Dict[str, Any]:
        return self._handle(
            requests.get(
                f"{self.base_url}/api/dataset/stats",
                headers=self._headers(),
                params={"file_path": file_path},
                timeout=60,
            )
        )

    def train_model(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/ml/train", headers=self._headers(), json=payload, timeout=180)
        )

    def list_models(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/api/ml/models", headers=self._headers(), timeout=15))

    def activate_model(self, version_tag: str) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/ml/load/{version_tag}", headers=self._headers(), timeout=15)
        )

    def compare_models(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/api/ml/compare", headers=self._headers(), timeout=15))

    def predict_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/ml/predict", headers=self._headers(), json=payload, timeout=30)
        )

    def batch_predict(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/ml/batch-predict", headers=self._headers(), json=payload, timeout=120)
        )

    def calculate_risk(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/risk/calculate", headers=self._headers(), json=payload, timeout=15)
        )

    def risk_history(self, limit: int = 100) -> Dict[str, Any]:
        return self._handle(
            requests.get(f"{self.base_url}/api/risk/history", headers=self._headers(), params={"limit": limit}, timeout=15)
        )

    def list_policies(self) -> Dict[str, Any]:
        return self._handle(requests.get(f"{self.base_url}/api/risk/policies", headers=self._headers(), timeout=15))

    def evaluate_harness(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/harness/evaluate", headers=self._headers(), json=payload, timeout=15)
        )

    def harness_decisions(self, limit: int = 100) -> Dict[str, Any]:
        return self._handle(
            requests.get(f"{self.base_url}/api/harness/decisions", headers=self._headers(), params={"limit": limit}, timeout=15)
        )

    def update_policy(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._handle(
            requests.post(f"{self.base_url}/api/harness/policy/update", headers=self._headers(), json=payload, timeout=15)
        )

    def list_reviews(self, status_filter: str = "PENDING") -> Dict[str, Any]:
        return self._handle(
            requests.get(
                f"{self.base_url}/api/hitl/pending",
                headers=self._headers(),
                params={"status_filter": status_filter},
                timeout=15,
            )
        )

    def decide_review(self, incident_id: str, action: str, reason: str, escalate_to_role: str = "senior_analyst") -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/hitl/{incident_id}/{action.lower()}",
                headers=self._headers(),
                json={"reason": reason, "escalate_to_role": escalate_to_role},
                timeout=15,
            )
        )

    def execute_simulation(self, incident_id: str, authorization_token: str) -> Dict[str, Any]:
        return self._handle(
            requests.post(
                f"{self.base_url}/api/simulator/execute",
                headers=self._headers(),
                json={"incident_id": incident_id, "authorization_token": authorization_token},
                timeout=15,
            )
        )

    def simulation_history(self, limit: int = 100) -> Dict[str, Any]:
        return self._handle(
            requests.get(f"{self.base_url}/api/simulator/history", headers=self._headers(), params={"limit": limit}, timeout=15)
        )

    def audit_logs(self, component: Optional[str] = None, outcome: Optional[str] = None, limit: int = 200) -> Dict[str, Any]:
        params: Dict[str, Any] = {"limit": limit}
        if component and component != "ALL":
            params["component"] = component
        if outcome and outcome != "ALL":
            params["outcome"] = outcome
        return self._handle(requests.get(f"{self.base_url}/api/audit/logs", headers=self._headers(), params=params, timeout=15))

    def incidents(self, risk_category: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        params: Dict[str, Any] = {"limit": limit}
        if risk_category and risk_category != "ALL":
            params["risk_category"] = risk_category
        return self._handle(requests.get(f"{self.base_url}/api/audit/incidents", headers=self._headers(), params=params, timeout=20))

    def export_audit_csv(self) -> str:
        return self._handle(requests.get(f"{self.base_url}/api/audit/export/csv", headers=self._headers(), timeout=20))
