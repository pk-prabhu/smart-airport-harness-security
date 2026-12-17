"""Main Streamlit Security Operations Center (SOC) Application."""

import sys
from pathlib import Path
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dashboard.api_client import SOCApiClient, resolve_backend_url
from dashboard.pages.operations_pages import (
    render_audit_page,
    render_harness_page,
    render_hitl_page,
    render_model_evaluation_page,
    render_reports_page,
    render_simulator_page,
)
from dashboard.pages.soc_pages import (
    render_dataset_page,
    render_login_page,
    render_overview_page,
    render_risk_assessment_page,
    render_threat_analysis_page,
    render_threat_detection_page,
)
from dashboard.theme import apply_soc_theme


PAGES = [
    "1. Login",
    "2. Overview Dashboard",
    "3. Dataset Management",
    "4. Threat Detection",
    "5. Threat Analysis",
    "6. Risk Assessment",
    "7. Harness Control Center",
    "8. Human-in-the-Loop Review",
    "9. Response Simulator",
    "10. Audit Logs",
    "11. Model Evaluation",
    "12. Reports and Export",
]


def main() -> None:
    st.set_page_config(
        page_title="Smart Airport Risk-Adaptive SOC",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_soc_theme()

    token = st.session_state.get("token")
    user = st.session_state.get("user")
    configured_url = st.session_state.get("backend_api_url") or resolve_backend_url()
    client = SOCApiClient(base_url=configured_url, token=token)

    with st.sidebar:
        st.markdown("## 🛡️ Smart Airport SOC")
        st.caption("Risk-Adaptive HITL AI Security")
        try:
            health = client.health()
            st.success(f"API Online | DB: {health['database_backend']}")
        except Exception:
            st.error(f"Backend API Offline ({configured_url})")
            with st.expander("Configure Backend API URL"):
                new_url = st.text_input("FastAPI URL", value=configured_url, placeholder="https://your-api.onrender.com")
                if st.button("Connect Backend"):
                    st.session_state["backend_api_url"] = new_url.strip().rstrip("/")
                    st.rerun()

        if user:
            st.markdown(f"**Operator:** `{user['username']}` (`{user['role']}`)")
            if st.button("Logout"):
                try:
                    client.logout()
                except Exception:
                    pass
                st.session_state.pop("token", None)
                st.session_state.pop("user", None)
                st.rerun()
        else:
            st.warning("Not signed in")

        selected_page = st.radio("Navigation", PAGES, index=1 if user else 0)

    if not token and selected_page != "1. Login":
        st.warning("Please authenticate first on the Login page.")
        render_login_page(client)
        return

    dispatch = {
        "1. Login": render_login_page,
        "2. Overview Dashboard": render_overview_page,
        "3. Dataset Management": render_dataset_page,
        "4. Threat Detection": render_threat_detection_page,
        "5. Threat Analysis": render_threat_analysis_page,
        "6. Risk Assessment": render_risk_assessment_page,
        "7. Harness Control Center": render_harness_page,
        "8. Human-in-the-Loop Review": render_hitl_page,
        "9. Response Simulator": render_simulator_page,
        "10. Audit Logs": render_audit_page,
        "11. Model Evaluation": render_model_evaluation_page,
        "12. Reports and Export": render_reports_page,
    }
    try:
        dispatch[selected_page](client)
    except Exception as exc:
        st.error(f"Dashboard operation error: {exc}")


if __name__ == "__main__":
    main()
