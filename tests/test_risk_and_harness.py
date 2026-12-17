"""Unit tests for Risk Assessment Engine and Risk-Adaptive Harness Policy Engine."""

from database.init_db import DEFAULT_ACTION_POLICIES, DEFAULT_POLICY_WEIGHTS, DEFAULT_ZONE_IMPACTS
from harness.action_validator import ActionValidator
from harness.permission_checker import PermissionChecker
from harness.policy_engine import HarnessPolicyEngine
from harness.risk_engine import RiskAssessmentEngine


def _engines():
    risk_eng = RiskAssessmentEngine(
        policy_version_tag="policy-test",
        low_risk_threshold=0.35,
        high_risk_threshold=0.70,
        min_confidence_threshold=0.60,
        weights=DEFAULT_POLICY_WEIGHTS,
        zone_impacts=DEFAULT_ZONE_IMPACTS,
        action_policies=DEFAULT_ACTION_POLICIES,
    )
    harness_eng = HarnessPolicyEngine(
        action_policies=DEFAULT_ACTION_POLICIES,
        min_confidence_threshold=0.60,
    )
    return risk_eng, harness_eng


def test_low_risk_level_1_permits_reversible_simulation():
    risk_eng, harness_eng = _engines()
    risk = risk_eng.assess(
        predicted_class="BENIGN",
        attack_category="BENIGN",
        confidence=0.96,
        airport_zone="Terminal_WiFi",
        proposed_action="LOG_AND_MONITOR",
    )
    assert risk.risk_category == "LOW"
    decision = harness_eng.evaluate(
        risk=risk,
        proposed_action="LOG_AND_MONITOR",
        target_entity="sim://Terminal_WiFi/10.0.0.2",
    )
    assert decision.authority_level == "LEVEL_1_LOW"
    assert decision.decision == "PERMIT_SIMULATION"
    assert decision.action_permitted is True
    assert decision.requires_human_approval is False


def test_medium_risk_level_2_requires_human_review():
    risk_eng, harness_eng = _engines()
    risk = risk_eng.assess(
        predicted_class="MALICIOUS",
        attack_category="PortScan",
        confidence=0.88,
        airport_zone="Corporate_Operations",
        proposed_action="SIMULATE_BLOCKLIST_ENTRY",
    )
    assert risk.risk_category == "MEDIUM"
    decision = harness_eng.evaluate(
        risk=risk,
        proposed_action="SIMULATE_BLOCKLIST_ENTRY",
        target_entity="sim://Corporate_Operations/10.0.0.5",
    )
    assert decision.authority_level == "LEVEL_2_MEDIUM"
    assert decision.decision == "REQUIRE_HUMAN_REVIEW"
    assert decision.action_permitted is False
    assert decision.requires_human_approval is True


def test_high_risk_level_3_holds_for_authorization():
    risk_eng, harness_eng = _engines()
    risk = risk_eng.assess(
        predicted_class="MALICIOUS",
        attack_category="Infiltration",
        confidence=0.95,
        airport_zone="ATC_Radar_Telemetry",
        proposed_action="ISOLATE_AIRPORT_SUBSYSTEM_SIM",
    )
    assert risk.risk_category == "HIGH"
    decision = harness_eng.evaluate(
        risk=risk,
        proposed_action="ISOLATE_AIRPORT_SUBSYSTEM_SIM",
        target_entity="sim://ATC_Radar_Telemetry/10.1.1.9",
    )
    assert decision.authority_level == "LEVEL_3_HIGH"
    assert decision.decision == "HOLD_FOR_AUTHORIZATION"
    assert decision.action_permitted is False
    assert decision.requires_human_approval is True
    assert decision.required_role == "senior_analyst"


def test_uncertain_prediction_blocks_autonomous_action():
    risk_eng, harness_eng = _engines()
    risk = risk_eng.assess(
        predicted_class="MALICIOUS",
        attack_category="PortScan",
        confidence=0.42,  # Below 0.60 threshold
        airport_zone="Terminal_WiFi",
        proposed_action="GENERATE_ALERT",
    )
    assert risk.risk_category == "UNCERTAIN"
    decision = harness_eng.evaluate(
        risk=risk,
        proposed_action="GENERATE_ALERT",
        target_entity="sim://Terminal_WiFi/10.0.0.9",
    )
    assert decision.authority_level == "UNCERTAIN"
    assert decision.decision == "REQUEST_INVESTIGATION"
    assert decision.action_permitted is False


def test_confidence_separate_from_severity_and_real_infra_blocked():
    risk_eng, harness_eng = _engines()
    # High confidence alone on BENIGN vs MALICIOUS produces very different severities
    r_benign = risk_eng.assess(
        predicted_class="BENIGN",
        attack_category="BENIGN",
        confidence=0.99,
        airport_zone="Terminal_WiFi",
        proposed_action="LOG_AND_MONITOR",
    )
    r_attack = risk_eng.assess(
        predicted_class="MALICIOUS",
        attack_category="DDoS",
        confidence=0.99,
        airport_zone="Terminal_WiFi",
        proposed_action="LOG_AND_MONITOR",
    )
    assert r_attack.threat_severity > r_benign.threat_severity
    assert r_attack.risk_score > r_benign.risk_score

    # Forbidden real-infrastructure command must be denied
    valid, _ = ActionValidator.validate("iptables -A INPUT -j DROP", "real_firewall")
    assert valid is False
    bad_decision = harness_eng.evaluate(
        risk=r_benign,
        proposed_action="iptables_drop",
        target_entity="sim://Terminal_WiFi/10.0.0.1",
    )
    assert bad_decision.decision == "DENY"
    assert bad_decision.action_permitted is False

    # Permission checker blocks viewers from authorizing anything
    assert PermissionChecker.user_can_authorize("viewer", "analyst") is False
    assert PermissionChecker.user_can_authorize("analyst", "senior_analyst") is False
    assert PermissionChecker.user_can_authorize("senior_analyst", "senior_analyst") is True
