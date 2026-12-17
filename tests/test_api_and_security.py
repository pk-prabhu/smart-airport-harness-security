"""End-to-end API, HITL, Simulator, Audit, DB relationship, and Harness bypass-prevention tests."""

from backend.models.orm import AuditLog, HarnessDecision, HumanReview, ResponseAction, RiskAssessment, ThreatDetection
from tests.conftest import login_token


def _train_model_via_api(client, token: str, dataset_path: str):
    resp = client.post(
        "/api/ml/train",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "dataset_path": str(dataset_path),
            "algorithm": "random_forest",
            "dataset_name": "CIC-IDS2017-Test",
            "max_features": 12,
            "random_seed": 42,
            "set_active": True,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_auth_logout_invalidation_and_rbac(client):
    token = login_token(client, "analyst1", "Analyst@123")
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"

    # Logout invalidates token
    lo = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert lo.status_code == 200
    me_after = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_after.status_code == 401


def test_full_pipeline_hitl_approval_rejection_escalation_and_bypass_prevention(client, db_session, test_dataset_path):
    analyst_tok = login_token(client, "analyst1", "Analyst@123")
    senior_tok = login_token(client, "senior_ops", "Senior@123")
    viewer_tok = login_token(client, "viewer1", "Viewer@123")

    _train_model_via_api(client, analyst_tok, test_dataset_path)

    # 1. Trigger a HIGH-RISK incident on ATC_Radar_Telemetry requiring senior_analyst
    high_payload = {
        "airport_zone": "ATC_Radar_Telemetry",
        "src_ip": "10.99.0.55",
        "dst_port": 502,
        "is_synthetic": True,
        "proposed_action": "ISOLATE_AIRPORT_SUBSYSTEM_SIM",
        "features": {
            "Destination Port": 502,
            "Flow Duration": 5000000.0,
            "Total Fwd Packets": 120,
            "Total Backward Packets": 90,
            "Total Length of Fwd Packets": 70000.0,
            "Total Length of Bwd Packets": 50000.0,
            "Fwd Packet Length Max": 900.0,
            "Fwd Packet Length Mean": 580.0,
            "Bwd Packet Length Max": 750.0,
            "Flow Bytes/s": 24000.0,
            "Flow Packets/s": 42.0,
            "Flow IAT Mean": 24000.0,
            "SYN Flag Count": 0,
            "ACK Flag Count": 1,
            "RST Flag Count": 0,
            "Average Packet Size": 580.0,
            "Init_Win_bytes_forward": 29200,
            "Active Mean": 1000000.0,
            "Idle Mean": 2000000.0,
        },
    }
    pred_resp = client.post(
        "/api/ml/predict",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json=high_payload,
    )
    assert pred_resp.status_code == 200, pred_resp.text
    inc1 = pred_resp.json()
    inc1_id = inc1["incident_id"]
    assert inc1["harness"]["authority_level"] == "LEVEL_3_HIGH"
    assert inc1["harness"]["action_permitted"] is False
    assert inc1["simulated_action"] is None

    # SECURITY TEST 1: Cannot bypass Harness by calling simulator directly with forged token or unapproved token
    bypass_forged = client.post(
        "/api/simulator/execute",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"incident_id": inc1_id, "authorization_token": "forged-token"},
    )
    assert bypass_forged.status_code == 403

    bypass_held = client.post(
        "/api/simulator/execute",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"incident_id": inc1_id, "authorization_token": inc1["harness"]["authorization_token"]},
    )
    assert bypass_held.status_code == 403

    # SECURITY TEST 2: Unauthorized roles (viewer, tier-1 analyst) cannot approve high-risk senior_analyst incident
    unauth_viewer = client.post(
        f"/api/hitl/{inc1_id}/approve",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={"reason": "Trying to approve as viewer"},
    )
    assert unauth_viewer.status_code == 403

    unauth_analyst = client.post(
        f"/api/hitl/{inc1_id}/approve",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"reason": "Trying to approve without senior role"},
    )
    assert unauth_analyst.status_code == 403

    # Authorized senior_ops approves inc1
    approve_resp = client.post(
        f"/api/hitl/{inc1_id}/approve",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"reason": "Confirmed anomalous ICS traffic on testbed; safe to isolate simulator twin."},
    )
    assert approve_resp.status_code == 200, approve_resp.text
    auth_tok_1 = approve_resp.json()["authorization_token"]

    # SECURITY TEST 3: Duplicate approval must be prevented (409 Conflict)
    dup_resp = client.post(
        f"/api/hitl/{inc1_id}/approve",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"reason": "Duplicate approval attempt"},
    )
    assert dup_resp.status_code == 409

    # Simulator execution now succeeds with valid Harness authorization token
    sim_resp = client.post(
        "/api/simulator/execute",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"incident_id": inc1_id, "authorization_token": auth_tok_1},
    )
    assert sim_resp.status_code == 200, sim_resp.text
    assert sim_resp.json()["execution_mode"] == "SIMULATION_ONLY"
    assert sim_resp.json()["details"]["external_infra_touched"] is False

    # 2. Trigger second incident and REJECT it — verify rejected action NEVER executes
    pred_resp2 = client.post(
        "/api/ml/predict",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json=high_payload,
    )
    inc2_id = pred_resp2.json()["incident_id"]
    tok2 = pred_resp2.json()["harness"]["authorization_token"]

    rej_resp = client.post(
        f"/api/hitl/{inc2_id}/reject",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"reason": "Scheduled maintenance traffic; reject isolation."},
    )
    assert rej_resp.status_code == 200
    assert rej_resp.json()["action_permitted"] is False

    sim_blocked = client.post(
        "/api/simulator/execute",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"incident_id": inc2_id, "authorization_token": tok2},
    )
    assert sim_blocked.status_code == 403

    # 3. Trigger third incident and ESCALATE it — verify held state
    pred_resp3 = client.post(
        "/api/ml/predict",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={**high_payload, "airport_zone": "Corporate_Operations", "proposed_action": "SIMULATE_BLOCKLIST_ENTRY"},
    )
    inc3_id = pred_resp3.json()["incident_id"]
    esc_resp = client.post(
        f"/api/hitl/{inc3_id}/escalate",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"reason": "Escalating to senior ops for secondary review.", "escalate_to_role": "senior_analyst"},
    )
    assert esc_resp.status_code == 200
    assert esc_resp.json()["review_status"] == "ESCALATED"
    assert esc_resp.json()["action_permitted"] is False

    # Verify DB relationships, dashboard overview, model comparison, and audit logs
    assert db_session.query(ThreatDetection).count() == 3
    assert db_session.query(RiskAssessment).count() == 3
    assert db_session.query(HarnessDecision).count() == 3
    assert db_session.query(HumanReview).count() == 3
    assert db_session.query(ResponseAction).count() == 1
    assert db_session.query(AuditLog).count() >= 5

    ov = client.get("/api/dashboard/overview", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert ov.status_code == 200
    assert ov.json()["metrics"]["total_network_events"] == 3
    assert ov.json()["metrics"]["approved_actions"] == 1
    assert ov.json()["metrics"]["rejected_actions"] == 1

    cmp_resp = client.get("/api/ml/compare", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert cmp_resp.status_code == 200
    assert len(cmp_resp.json()["comparison"]) == 1

    csv_resp = client.get("/api/audit/export/csv", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert csv_resp.status_code == 200
    assert "SIMULATOR_ACTION_EXECUTED" in csv_resp.text
