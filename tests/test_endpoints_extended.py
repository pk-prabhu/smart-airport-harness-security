"""Additional API endpoint tests covering dataset management, risk, harness policy updates, and Level-1 auto-simulation."""

from tests.conftest import login_token


def test_dataset_risk_harness_and_level1_endpoints(client, test_dataset_path):
    analyst_tok = login_token(client, "analyst1", "Analyst@123")
    senior_tok = login_token(client, "senior_ops", "Senior@123")

    # 1. Dataset synthetic generation + list + validate + preview
    gen = client.post(
        "/api/dataset/generate-synthetic-scenarios",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"n_samples": 120, "seed": 7, "filename": "pytest_temp_scenarios.csv"},
    )
    assert gen.status_code == 200, gen.text
    rel_path = gen.json()["relative_path"]
    assert gen.json()["is_synthetic"] is True

    prev = client.get(
        "/api/dataset/preview",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        params={"file_path": rel_path, "rows": 5},
    )
    assert prev.status_code == 200
    assert len(prev.json()["rows"]) == 5

    # 2. Risk & Harness endpoints
    r_calc = client.post(
        "/api/risk/calculate",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={
            "predicted_class": "MALICIOUS",
            "attack_category": "DDoS",
            "confidence": 0.91,
            "airport_zone": "Flight_Info_Display",
            "proposed_action": "SIMULATE_BLOCKLIST_ENTRY",
        },
    )
    assert r_calc.status_code == 200
    assert r_calc.json()["risk_category"] == "MEDIUM"

    h_eval = client.post(
        "/api/harness/evaluate",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={
            "predicted_class": "BENIGN",
            "attack_category": "BENIGN",
            "confidence": 0.95,
            "airport_zone": "Terminal_WiFi",
            "proposed_action": "LOG_AND_MONITOR",
            "target_entity": "sim://Terminal_WiFi/192.168.1.5",
        },
    )
    assert h_eval.status_code == 200
    assert h_eval.json()["authority_level"] == "LEVEL_1_LOW"
    assert h_eval.json()["action_permitted"] is True

    # Policy update forbidden for tier-1 analyst, permitted for senior_analyst
    pol_fail = client.post(
        "/api/harness/policy/update",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"description": "Unauthorized update", "low_risk_threshold": 0.30, "high_risk_threshold": 0.70, "min_confidence_threshold": 0.65},
    )
    assert pol_fail.status_code == 403

    pol_ok = client.post(
        "/api/harness/policy/update",
        headers={"Authorization": f"Bearer {senior_tok}"},
        json={"description": "Senior update", "low_risk_threshold": 0.35, "high_risk_threshold": 0.72, "min_confidence_threshold": 0.60},
    )
    assert pol_ok.status_code == 200

    # Clean up temporary scenario file created during test
    from pathlib import Path
    tmp_file = Path(rel_path)
    if tmp_file.exists():
        tmp_file.unlink()
