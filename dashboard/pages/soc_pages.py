"""SOC Dashboard pages 1-6: Login, Overview, Dataset Management, Threat Detection, Threat Analysis, Risk Assessment."""

import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.api_client import SOCApiClient
from dashboard.theme import RISK_COLORS, plotly_dark_layout, render_hero_banner, render_metric_card, risk_badge_html
from ml.dataset.synthetic_demo import AIRPORT_ZONES


def render_login_page(client: SOCApiClient) -> None:
    render_hero_banner(
        "SMART AIRPORT CYBER-PHYSICAL SOC",
        "Risk-Adaptive Human-in-the-Loop AI Security Console",
        "JWT-secured operator gateway separating ML Threat Detection, Multi-Factor Risk Scoring, Harness Authorization, and Isolated Simulation.",
    )

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Operator Login")
        with st.form("login_form"):
            username = st.text_input("Username", value="senior_ops")
            password = st.text_input("Password", type="password", value="Senior@123")
            submitted = st.form_submit_button("Sign In")
        if submitted:
            try:
                res = client.login(username, password)
                st.session_state["token"] = res["access_token"]
                st.session_state["user"] = res["user"]
                st.success(f"Authenticated as {res['user']['full_name']} ({res['user']['role']}).")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

        st.info(
            "Seeded Demo Accounts (from database/init_db.py):\n"
            "- `admin` / `Admin@123` (role: admin)\n"
            "- `senior_ops` / `Senior@123` (role: senior_analyst)\n"
            "- `analyst1` / `Analyst@123` (role: analyst)\n"
            "- `viewer1` / `Viewer@123` (role: viewer)"
        )

    with col2:
        st.subheader("Register New Operator")
        with st.form("register_form"):
            r_user = st.text_input("New Username")
            r_email = st.text_input("Email")
            r_name = st.text_input("Full Name")
            r_pass = st.text_input("Password (min 6 chars)", type="password")
            r_role = st.selectbox("Role", ["analyst", "senior_analyst", "viewer"])
            reg_submit = st.form_submit_button("Register Account")
        if reg_submit:
            try:
                user_res = client.register(r_user, r_email, r_name, r_pass, r_role)
                st.success(f"Registered operator '{user_res['username']}' ({user_res['role']}). You may now log in.")
            except Exception as exc:
                st.error(str(exc))


def render_overview_page(client: SOCApiClient) -> None:
    render_hero_banner(
        "LIVE SECURITY OPERATIONS CENTER",
        "Smart Airport Cyber-Physical Threat & Harness Overview",
        "Real-time telemetry across ATC Radar, Runway ICS, Baggage PLCs, Biometric Access, Flight Displays, and Terminal Networks.",
    )
    data = client.get_overview()
    m = data["metrics"]
    c = data["charts"]

    r1 = st.columns(5)
    with r1[0]:
        render_metric_card("Total Network Events", m["total_network_events"], "#38BDF8")
    with r1[1]:
        render_metric_card("Benign Events", m["benign_events"], "#10B981")
    with r1[2]:
        render_metric_card("Detected Attacks", m["detected_attacks"], "#EF4444")
    with r1[3]:
        render_metric_card("Critical (HIGH) Threats", m["critical_threats"], "#EF4444")
    with r1[4]:
        render_metric_card("Medium Risk Threats", m["medium_risk_threats"], "#F59E0B")

    r2 = st.columns(5)
    with r2[0]:
        render_metric_card("Low Risk Threats", m["low_risk_threats"], "#10B981")
    with r2[1]:
        render_metric_card("Pending HITL Reviews", m["pending_reviews"], "#F59E0B")
    with r2[2]:
        render_metric_card("Approved Actions", m["approved_actions"], "#10B981")
    with r2[3]:
        render_metric_card("Rejected Actions", m["rejected_actions"], "#EF4444")
    with r2[4]:
        render_metric_card("Simulated Responses", m["executed_simulations"], "#38BDF8")

    ch1, ch2, ch3 = st.columns(3)
    with ch1:
        td_dict = c["threat_distribution"]
        fig = px.pie(
            names=list(td_dict.keys()),
            values=list(td_dict.values()),
            color=list(td_dict.keys()),
            color_discrete_map={"BENIGN": "#10B981", "MALICIOUS": "#EF4444"},
            hole=0.45,
        )
        st.plotly_chart(plotly_dark_layout(fig, "Threat Distribution"), use_container_width=True)

    with ch2:
        rk_dict = c["risk_distribution"]
        fig2 = px.bar(
            x=list(rk_dict.keys()),
            y=list(rk_dict.values()),
            color=list(rk_dict.keys()),
            color_discrete_map=RISK_COLORS,
            labels={"x": "Risk Category", "y": "Count"},
        )
        st.plotly_chart(plotly_dark_layout(fig2, "Risk Category Distribution"), use_container_width=True)

    with ch3:
        ac_dict = c["attack_categories"] or {"NONE": 0}
        fig3 = px.bar(
            x=list(ac_dict.keys()),
            y=list(ac_dict.values()),
            labels={"x": "Attack Category", "y": "Count"},
            color_discrete_sequence=["#38BDF8"],
        )
        st.plotly_chart(plotly_dark_layout(fig3, "Attack Categories"), use_container_width=True)

    ch4, ch5 = st.columns(2)
    with ch4:
        hr_dict = c["human_review_stats"]
        fig4 = px.bar(
            x=list(hr_dict.keys()),
            y=list(hr_dict.values()),
            color=list(hr_dict.keys()),
            color_discrete_map={"PENDING_OR_ESCALATED": "#F59E0B", "APPROVED": "#10B981", "REJECTED": "#EF4444"},
            labels={"x": "Review Status", "y": "Count"},
        )
        st.plotly_chart(plotly_dark_layout(fig4, "Human-in-the-Loop Statistics"), use_container_width=True)

    with ch5:
        resp_dict = c["response_stats"] or {"NONE_EXECUTED": 0}
        fig5 = px.bar(
            x=list(resp_dict.keys()),
            y=list(resp_dict.values()),
            labels={"x": "Simulated Action", "y": "Count"},
            color_discrete_sequence=["#8B5CF6"],
        )
        st.plotly_chart(plotly_dark_layout(fig5, "Simulated Response Statistics"), use_container_width=True)

    st.subheader("Recent Incidents")
    inc_resp = client.incidents(limit=15)
    incidents = inc_resp.get("incidents", [])
    if incidents:
        df_inc = pd.DataFrame(incidents)[
            [
                "incident_id",
                "airport_zone",
                "predicted_class",
                "attack_category",
                "confidence",
                "risk_score",
                "risk_category",
                "authority_level",
                "harness_decision",
                "incident_status",
            ]
        ]
        st.dataframe(df_inc, use_container_width=True)
    else:
        st.info("No incidents processed yet. Use Dataset Management -> Model Evaluation -> Threat Detection to run events.")


def render_dataset_page(client: SOCApiClient) -> None:
    st.title("Dataset Management (CIC-IDS2017 / UNSW-NB15)")
    st.caption("Upload public cybersecurity CSVs, validate data quality, inspect class imbalance, or generate explicitly labeled synthetic benchmark scenarios.")

    tab_up, tab_syn, tab_inspect = st.tabs(["Upload CSV", "Generate Synthetic Scenarios", "Validate & Preview"])

    with tab_up:
        uploaded = st.file_uploader("Upload CIC-IDS2017 or UNSW-NB15 CSV file", type=["csv"])
        if uploaded is not None and st.button("Upload & Validate CSV"):
            with st.spinner("Uploading and validating CSV..."):
                res = client.upload_csv(uploaded.name, uploaded.getvalue())
            st.success(f"Uploaded to `{res['relative_path']}`")
            st.json(res["validation_report"])

    with tab_syn:
        st.warning("Synthetic records are strictly labeled `is_synthetic=True` in `data/scenarios/` and are never represented as genuine CIC-IDS2017 records.")
        n_samples = st.slider("Number of synthetic scenario rows", 200, 5000, 1200, step=100)
        seed = st.number_input("Random Seed", value=42, step=1)
        fname = st.text_input("Output Filename", value="synthetic_airport_scenarios.csv")
        if st.button("Generate Synthetic Scenarios"):
            res = client.generate_synthetic(int(n_samples), int(seed), fname)
            st.success(f"Generated `{res['relative_path']}`")
            st.json(res["validation_report"])

    with tab_inspect:
        ds_list = client.list_datasets().get("datasets", [])
        if not ds_list:
            st.info("No CSV datasets found in `data/raw/` or `data/scenarios/`. Upload a CSV or generate synthetic scenarios.")
            return

        paths = [d["relative_path"] for d in ds_list]
        selected = st.selectbox("Select Dataset File", paths)
        c1, c2 = st.columns(2)
        if c1.button("Run Validation Report"):
            rep = client.validate_dataset(selected)
            st.json(rep)
        if c2.button("Preview Top 20 Rows"):
            prev = client.preview_dataset(selected, rows=20)
            st.write(f"Detected Family: **{prev['dataset_family']}** | Label Column: **{prev['label_column']}**")
            st.dataframe(pd.DataFrame(prev["rows"]), use_container_width=True)


def render_threat_detection_page(client: SOCApiClient) -> None:
    st.title("Threat Detection & Pipeline Execution")
    st.caption("Events flow strictly: ML Detection -> Independent Risk Engine -> Harness Authority Gate -> HITL Queue or Level-1 Simulation.")

    mode = st.radio("Detection Mode", ["Batch Process from Dataset CSV", "Single Event Manual Simulation"], horizontal=True)

    if mode == "Batch Process from Dataset CSV":
        ds_list = client.list_datasets().get("datasets", [])
        if not ds_list:
            st.warning("No datasets found. Go to Dataset Management first.")
            return
        selected = st.selectbox("Source CSV", [d["relative_path"] for d in ds_list])
        col1, col2, col3 = st.columns(3)
        limit = col1.slider("Events to stream", 1, 50, 10)
        zone = col2.selectbox("Default Airport Zone (if absent in CSV)", AIRPORT_ZONES)
        auto_exec = col3.checkbox("Auto-execute Level-1 (LOW) permitted simulations", value=True)

        if st.button("Run Detection Pipeline on Batch"):
            with st.spinner("Running ML detection + Risk + Harness pipeline..."):
                res = client.batch_predict(
                    {
                        "dataset_path": selected,
                        "limit": limit,
                        "default_airport_zone": zone,
                        "is_synthetic": "scenarios" in selected,
                        "auto_execute_if_permitted": auto_exec,
                    }
                )
            st.success(f"Processed {res['processed_count']} network events through ML -> Risk -> Harness.")
            rows = []
            for inc in res["incidents"]:
                rows.append(
                    {
                        "incident_id": inc["incident_id"],
                        "zone": inc["airport_zone"],
                        "predicted_class": inc["detection"]["predicted_class"],
                        "attack_category": inc["detection"]["attack_category"],
                        "confidence": inc["detection"]["confidence"],
                        "risk_score": inc["risk"]["risk_score"],
                        "risk_category": inc["risk"]["risk_category"],
                        "authority_level": inc["harness"]["authority_level"],
                        "decision": inc["harness"]["decision"],
                        "status": inc["harness"]["incident_status"],
                    }
                )
            st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else:
        with st.form("single_event_form"):
            c1, c2, c3 = st.columns(3)
            zone = c1.selectbox("Airport Cyber-Physical Zone", AIRPORT_ZONES)
            src_ip = c2.text_input("Source IP", value="192.168.50.14")
            dst_port = c3.number_input("Destination Port", value=502, min_value=1, max_value=65535)

            f1, f2, f3 = st.columns(3)
            flow_dur = f1.number_input("Flow Duration", value=12000.0)
            fwd_pkts = f2.number_input("Total Fwd Packets", value=450)
            bwd_pkts = f3.number_input("Total Backward Packets", value=2)

            f4, f5, f6 = st.columns(3)
            pkt_mean = f4.number_input("Fwd Packet Length Mean", value=68.0)
            flow_bytes_s = f5.number_input("Flow Bytes/s", value=2500000.0)
            syn_flag = f6.selectbox("SYN Flag Count", [0, 1], index=1)

            proposed_override = st.selectbox(
                "Optional Proposed Action Override",
                ["AUTO_RECOMMEND", "LOG_AND_MONITOR", "GENERATE_ALERT", "FLAG_SUSPICIOUS_ACTIVITY", "SIMULATE_BLOCKLIST_ENTRY", "RESTRICT_TEST_ACCOUNT", "ISOLATE_AIRPORT_SUBSYSTEM_SIM"],
            )
            submit = st.form_submit_button("Detect & Evaluate Through Harness")

        if submit:
            features = {
                "Destination Port": dst_port,
                "Flow Duration": flow_dur,
                "Total Fwd Packets": fwd_pkts,
                "Total Backward Packets": bwd_pkts,
                "Total Length of Fwd Packets": fwd_pkts * pkt_mean,
                "Total Length of Bwd Packets": bwd_pkts * 40.0,
                "Fwd Packet Length Max": pkt_mean * 1.2,
                "Fwd Packet Length Mean": pkt_mean,
                "Bwd Packet Length Max": 40.0,
                "Flow Bytes/s": flow_bytes_s,
                "Flow Packets/s": (fwd_pkts + bwd_pkts) / max(flow_dur / 1e6, 1e-4),
                "Flow IAT Mean": flow_dur / max(fwd_pkts + bwd_pkts, 1),
                "SYN Flag Count": syn_flag,
                "ACK Flag Count": 1,
                "RST Flag Count": 0,
                "Average Packet Size": pkt_mean,
                "Init_Win_bytes_forward": 8192,
                "Active Mean": flow_dur * 0.2,
                "Idle Mean": flow_dur * 0.3,
            }
            payload = {
                "airport_zone": zone,
                "src_ip": src_ip,
                "dst_port": int(dst_port),
                "is_synthetic": True,
                "proposed_action": None if proposed_override == "AUTO_RECOMMEND" else proposed_override,
                "features": features,
            }
            res = client.predict_event(payload)
            st.markdown(
                f"### Incident `{res['incident_id']}` — {risk_badge_html(res['risk']['risk_category'])}",
                unsafe_allow_html=True,
            )
            st.json(res)


def render_threat_analysis_page(client: SOCApiClient) -> None:
    st.title("Threat Analysis & SHAP Explainability")
    incidents = client.incidents(limit=100).get("incidents", [])
    if not incidents:
        st.info("No incidents recorded yet.")
        return

    ids = [i["incident_id"] for i in incidents]
    sel_id = st.selectbox("Select Incident to Inspect", ids)
    inc = next(i for i in incidents if i["incident_id"] == sel_id)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Predicted Class", inc["predicted_class"])
    c2.metric("Attack Category", inc["attack_category"] or "N/A")
    c3.metric("Confidence", f"{inc['confidence']:.2%}")
    c4.metric("Risk Score", f"{inc['risk_score']:.3f} ({inc['risk_category']})")

    shap_exp = inc.get("shap_explanation") or {}
    contribs = shap_exp.get("top_contributions", [])
    if contribs:
        df_shap = pd.DataFrame(contribs)
        fig = px.bar(
            df_shap,
            x="shap_value",
            y="feature",
            orientation="h",
            color="shap_value",
            color_continuous_scale=["#10B981", "#F59E0B", "#EF4444"],
        )
        st.plotly_chart(plotly_dark_layout(fig, f"Feature Attribution ({shap_exp.get('method', 'SHAP')})"), use_container_width=True)
    else:
        st.info("SHAP explanation was not generated for this batch row.")

    st.subheader("Harness Rationale & Factor Breakdown")
    st.write(inc["rationale"])
    st.json(inc.get("factor_explanations", {}))


def render_risk_assessment_page(client: SOCApiClient) -> None:
    st.title("Independent Risk Assessment Engine")
    st.caption("Evaluates Threat Severity, Prediction Confidence, Operational Impact, Permissions, and Reversibility independently from ML.")

    with st.form("risk_calc_form"):
        c1, c2, c3 = st.columns(3)
        pred_cls = c1.selectbox("Predicted Class", ["MALICIOUS", "BENIGN"])
        attack_cat = c2.selectbox("Attack Category", ["DDoS", "PortScan", "FTP-Patator", "Infiltration", "BENIGN"])
        conf = c3.slider("Prediction Confidence", 0.10, 1.00, 0.88, 0.01)

        c4, c5 = st.columns(2)
        zone = c4.selectbox("Airport Cyber-Physical Zone", AIRPORT_ZONES)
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
        submitted = st.form_submit_button("Calculate Risk Score")

    if submitted:
        res = client.calculate_risk(
            {
                "predicted_class": pred_cls,
                "attack_category": attack_cat,
                "confidence": conf,
                "airport_zone": zone,
                "proposed_action": action,
            }
        )
        st.markdown(f"### Risk Result: {risk_badge_html(res['risk_category'])} (`{res['risk_score']:.4f}`)", unsafe_allow_html=True)
        st.json(res)

    st.subheader("Stored Risk Assessments")
    hist = client.risk_history(limit=100).get("assessments", [])
    if hist:
        st.dataframe(pd.DataFrame(hist).drop(columns=["factor_explanations"]), use_container_width=True)
