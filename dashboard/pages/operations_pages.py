"""SOC Dashboard pages 7-12: Harness Control Center, HITL Review, Simulator, Audit Logs, Model Evaluation, Reports."""

import json
from pathlib import Path
import pandas as pd
import plotly.express as px
import plotly.figure_factory as ff
import streamlit as st

from dashboard.api_client import SOCApiClient
from dashboard.theme import RISK_COLORS, plotly_dark_layout, risk_badge_html
from ml.dataset.synthetic_demo import AIRPORT_ZONES


def render_harness_page(client: SOCApiClient) -> None:
    st.title("Harness Control Center (Risk-Adaptive Authority Engine)")
    st.caption("Central non-bypassable policy gate controlling AI autonomy across LEVEL_1_LOW, LEVEL_2_MEDIUM, LEVEL_3_HIGH, and UNCERTAIN.")

    tab_eval, tab_pol, tab_hist = st.tabs(["Policy Dry-Run Evaluator", "Active Policy & Thresholds", "Harness Decisions Ledger"])

    with tab_eval:
        with st.form("harness_eval_form"):
            c1, c2, c3 = st.columns(3)
            pred_cls = c1.selectbox("Predicted Class", ["MALICIOUS", "BENIGN"])
            attack_cat = c2.selectbox("Attack Category", ["DDoS", "PortScan", "FTP-Patator", "Infiltration", "BENIGN"])
            conf = c3.slider("Model Confidence", 0.10, 1.00, 0.90, 0.01)

            c4, c5 = st.columns(2)
            zone = c4.selectbox("Airport Zone", AIRPORT_ZONES)
            action = c5.selectbox(
                "Proposed Action",
                [
                    "LOG_AND_MONITOR",
                    "GENERATE_ALERT",
                    "FLAG_SUSPICIOUS_ACTIVITY",
                    "SIMULATE_BLOCKLIST_ENTRY",
                    "RESTRICT_TEST_ACCOUNT",
                    "ISOLATE_AIRPORT_SUBSYSTEM_SIM",
                ],
            )
            run_eval = st.form_submit_button("Evaluate Through Harness")
        if run_eval:
            res = client.evaluate_harness(
                {
                    "predicted_class": pred_cls,
                    "attack_category": attack_cat,
                    "confidence": conf,
                    "airport_zone": zone,
                    "proposed_action": action,
                    "target_entity": f"sim://{zone}/10.0.0.15",
                }
            )
            st.markdown(
                f"### Authority: `{res['authority_level']}` | Decision: `{res['decision']}` | "
                f"Permitted: `{res['action_permitted']}`",
                unsafe_allow_html=True,
            )
            st.write(res["rationale"])
            st.json(res["validation_details"])

    with tab_pol:
        policies = client.list_policies().get("policies", [])
        if policies:
            active = next((p for p in policies if p["is_active"]), policies[0])
            st.subheader(f"Active Policy: `{active['version_tag']}`")
            st.json(active)

        st.subheader("Update Policy Thresholds (Senior Analyst / Admin)")
        with st.form("update_policy_form"):
            desc = st.text_input("Policy Change Description", value="Adjusted risk thresholds for SOC demonstration")
            low_t = st.slider("Low Risk Threshold", 0.10, 0.60, 0.35, 0.05)
            high_t = st.slider("High Risk Threshold", 0.40, 0.95, 0.70, 0.05)
            conf_t = st.slider("Minimum Confidence Threshold", 0.30, 0.95, 0.60, 0.05)
            up_btn = st.form_submit_button("Save New Policy Version")
        if up_btn:
            try:
                res = client.update_policy(
                    {
                        "description": desc,
                        "low_risk_threshold": low_t,
                        "high_risk_threshold": high_t,
                        "min_confidence_threshold": conf_t,
                    }
                )
                st.success(f"Activated new policy version: {res['version_tag']}")
            except Exception as exc:
                st.error(str(exc))

    with tab_hist:
        decisions = client.harness_decisions(limit=100).get("decisions", [])
        if decisions:
            st.dataframe(pd.DataFrame(decisions), use_container_width=True)
        else:
            st.info("No Harness decisions recorded yet.")


def render_hitl_page(client: SOCApiClient) -> None:
    st.title("Human-in-the-Loop (HITL) Operator Review Queue")
    st.caption("Medium-risk, high-risk, and uncertain incidents require explicit human authorization before any simulated response can execute.")

    status_filter = st.selectbox("Filter Queue Status", ["PENDING", "ESCALATED", "APPROVED", "REJECTED", "ALL"])
    reviews = client.list_reviews(status_filter=status_filter).get("reviews", [])

    if not reviews:
        st.info(f"No reviews found with filter `{status_filter}`.")
        return

    for rev in reviews:
        with st.expander(
            f"{rev['incident_id']} | {rev['threat_type']} | Risk: {rev['risk_score']:.3f} ({rev['risk_category']}) | "
            f"Status: {rev['review_status']} | Required Role: {rev['required_authorization']}",
            expanded=(rev["review_status"] in ("PENDING", "ESCALATED")),
        ):
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Confidence", f"{rev['confidence']:.2%}")
            c2.metric("Threat Severity", f"{rev['threat_severity']:.2f}")
            c3.metric("Operational Impact", f"{rev['operational_impact']:.2f}")
            c4.metric("Airport Zone", rev["airport_zone"])

            st.markdown(
                f"**AI Recommendation:** `{rev['ai_recommendation']}` &nbsp;|&nbsp; "
                f"**Harness Decision:** `{rev['harness_decision']}` ({rev['harness_authority_level']}) &nbsp;|&nbsp; "
                f"{risk_badge_html(rev['risk_category'])}",
                unsafe_allow_html=True,
            )
            st.write(f"**Explanation:** {rev['explanation']}")

            if rev["review_status"] in ("PENDING", "ESCALATED"):
                reason = st.text_input(
                    "Operator Decision Reason",
                    key=f"reason_{rev['incident_id']}",
                    placeholder="Enter justification for audit trail...",
                )
                b1, b2, b3 = st.columns(3)
                if b1.button("APPROVE & Execute Simulation", key=f"app_{rev['incident_id']}"):
                    try:
                        dec = client.decide_review(rev["incident_id"], "APPROVE", reason or "Verified by SOC operator.")
                        sim = client.execute_simulation(rev["incident_id"], dec["authorization_token"])
                        st.success(f"Approved and executed simulation: {sim['details']['summary']}")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
                if b2.button("REJECT (Block Action)", key=f"rej_{rev['incident_id']}"):
                    try:
                        client.decide_review(rev["incident_id"], "REJECT", reason or "False positive / unsafe action rejected.")
                        st.warning(f"Action rejected for {rev['incident_id']}. Simulator execution permanently blocked.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
                if b3.button("ESCALATE to Senior Ops", key=f"esc_{rev['incident_id']}"):
                    try:
                        client.decide_review(rev["incident_id"], "ESCALATE", reason or "Requires senior analyst review.", "senior_analyst")
                        st.info(f"Incident {rev['incident_id']} escalated to senior_analyst and held.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
            else:
                st.write(
                    f"**Final Reviewer:** `{rev['reviewer_username']}` | "
                    f"**Reason:** {rev['decision_reason']} | **Decided At:** {rev['decided_at']}"
                )


def render_simulator_page(client: SOCApiClient) -> None:
    st.title("Isolated Response Simulator")
    st.warning("ISOLATION GUARANTEE: All actions run strictly inside the local simulation database. No real airport networks, firewalls, or ICS systems are touched.")

    incidents = client.incidents(limit=100).get("incidents", [])
    permitted_unexecuted = [
        i for i in incidents if i.get("action_permitted") and i.get("authorization_token") and not i.get("simulated_action")
    ]
    if permitted_unexecuted:
        st.subheader("Permitted Incidents Ready for Simulation")
        sel = st.selectbox("Select Permitted Incident", [i["incident_id"] for i in permitted_unexecuted])
        chosen = next(i for i in permitted_unexecuted if i["incident_id"] == sel)
        st.write(f"Action: `{chosen['recommended_action']}` | Status: `{chosen['incident_status']}`")
        if st.button("Execute Authorized Simulation"):
            try:
                res = client.execute_simulation(chosen["incident_id"], chosen["authorization_token"])
                st.success(f"Executed: {res['details']['summary']}")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

    st.subheader("Executed Simulation History")
    hist = client.simulation_history(limit=100).get("actions", [])
    if hist:
        st.dataframe(pd.DataFrame(hist), use_container_width=True)
    else:
        st.info("No simulated responses executed yet.")


def render_audit_page(client: SOCApiClient) -> None:
    st.title("Immutable Audit Logs")
    c1, c2, c3 = st.columns(3)
    comp = c1.selectbox("Component", ["ALL", "auth", "database", "dataset", "ml", "harness", "hitl", "simulator"])
    outcome = c2.selectbox("Outcome", ["ALL", "SUCCESS", "HELD", "DENIED", "WARNING"])
    limit = c3.slider("Max Rows", 20, 500, 150)

    logs = client.audit_logs(component=comp, outcome=outcome, limit=limit).get("logs", [])
    if logs:
        st.dataframe(pd.DataFrame(logs), use_container_width=True)
    else:
        st.info("No matching audit logs found.")


def render_model_evaluation_page(client: SOCApiClient) -> None:
    st.title("ML Model Training & Evaluation")
    st.caption("Train Decision Tree, Random Forest, or XGBoost with leakage-free preprocessing and inspect real evaluation metrics.")

    ds_list = client.list_datasets().get("datasets", [])
    with st.form("train_model_form"):
        if ds_list:
            ds_path = st.selectbox("Training Dataset CSV", [d["relative_path"] for d in ds_list])
        else:
            ds_path = st.text_input("Dataset Path", value="data/scenarios/synthetic_airport_scenarios.csv")

        c1, c2, c3 = st.columns(3)
        algo = c1.selectbox("Algorithm", ["random_forest", "decision_tree", "xgboost"])
        ds_name = c2.text_input("Dataset Label", value="CIC-IDS2017")
        split_strat = c3.selectbox("Split Strategy", ["stratified", "temporal"])

        c4, c5, c6 = st.columns(3)
        max_feat = c4.slider("Max Selected Features", 5, 40, 19)
        test_sz = c5.slider("Test Split Ratio", 0.10, 0.35, 0.20, 0.05)
        seed = c6.number_input("Random Seed", value=42, step=1)

        train_btn = st.form_submit_button("Train & Evaluate Model")

    if train_btn:
        with st.spinner(f"Training {algo} with leakage-free pipeline..."):
            try:
                res = client.train_model(
                    {
                        "dataset_path": ds_path,
                        "algorithm": algo,
                        "dataset_name": ds_name,
                        "max_features": max_feat,
                        "test_size": test_sz,
                        "random_seed": int(seed),
                        "split_strategy": split_strat,
                        "set_active": True,
                    }
                )
                st.success(f"Trained & activated `{res['version_tag']}`!")
                st.json(res["metrics"])
            except Exception as exc:
                st.error(str(exc))

    st.subheader("Model Comparison")
    comp = client.compare_models().get("comparison", [])
    if comp:
        df_comp = pd.DataFrame(comp)
        st.dataframe(
            df_comp[["version_tag", "algorithm", "dataset_name", "is_active", "accuracy", "precision", "recall", "f1_score", "false_positive_rate", "roc_auc"]],
            use_container_width=True,
        )

        selected_tag = st.selectbox("Inspect Model Details & Activate", [c["version_tag"] for c in comp])
        if st.button("Set Selected Model Active"):
            client.activate_model(selected_tag)
            st.success(f"Activated `{selected_tag}`.")
            st.rerun()

        chosen = next(c for c in comp if c["version_tag"] == selected_tag)
        col_cm, col_fi = st.columns(2)
        with col_cm:
            cm_mat = chosen["confusion_matrix"]["matrix"]
            fig_cm = ff.create_annotated_heatmap(
                z=cm_mat,
                x=["Pred BENIGN", "Pred MALICIOUS"],
                y=["True BENIGN", "True MALICIOUS"],
                colorscale="Blues",
            )
            st.plotly_chart(plotly_dark_layout(fig_cm, f"Confusion Matrix ({selected_tag})"), use_container_width=True)

        with col_fi:
            fi = chosen.get("feature_importance") or {}
            if fi:
                top_fi = list(fi.items())[:12]
                fig_fi = px.bar(
                    x=[v for _, v in top_fi][::-1],
                    y=[k for k, _ in top_fi][::-1],
                    orientation="h",
                    labels={"x": "Importance", "y": "Feature"},
                    color_discrete_sequence=["#38BDF8"],
                )
                st.plotly_chart(plotly_dark_layout(fig_fi, "Top Feature Importances"), use_container_width=True)


def render_reports_page(client: SOCApiClient) -> None:
    st.title("Reports & Experiment Results Export")

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Export Audit Trail (CSV)")
        if st.button("Prepare Audit CSV Download"):
            csv_data = client.export_audit_csv()
            st.download_button(
                label="Download smart_airport_audit_logs.csv",
                data=csv_data,
                file_name="smart_airport_audit_logs.csv",
                mime="text/csv",
            )

    with c2:
        st.subheader("Export Incident Records (JSON)")
        if st.button("Prepare Incidents JSON Download"):
            inc = client.incidents(limit=500)
            st.download_button(
                label="Download smart_airport_incidents.json",
                data=json.dumps(inc, indent=2, default=str),
                file_name="smart_airport_incidents.json",
                mime="application/json",
            )

    st.subheader("Experimental Evaluation Results (reports/experiments/)")
    exp_csv = Path("reports/experiments/architecture_comparison.csv")
    if exp_csv.exists():
        st.dataframe(pd.read_csv(exp_csv), use_container_width=True)
        for img in sorted(Path("reports/graphs").glob("*.png")):
            st.image(str(img), caption=img.name)
    else:
        st.info("Run `python experiments/run_experiments.py` to generate experimental comparison tables and graphs.")
