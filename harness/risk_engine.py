"""Independent Risk Assessment Engine separating ML confidence from operational risk."""

from dataclasses import dataclass
from typing import Any, Dict, Optional


ATTACK_SEVERITY_MAP: Dict[str, float] = {
    "BENIGN": 0.05,
    "NORMAL": 0.05,
    "PORTSCAN": 0.45,
    "RECONNAISSANCE": 0.50,
    "ANALYSIS": 0.55,
    "FTP-PATATOR": 0.65,
    "SSH-PATATOR": 0.68,
    "BRUTEFORCE": 0.68,
    "DOS": 0.80,
    "DDOS": 0.85,
    "WEB ATTACK": 0.82,
    "BOT": 0.85,
    "BACKDOOR": 0.90,
    "EXPLOITS": 0.92,
    "INFILTRATION": 0.94,
    "HEARTBLEED": 0.95,
    "WORMS": 0.95,
    "MALICIOUS_UNSPECIFIED": 0.75,
}

DEFAULT_WEIGHTS = {
    "severity": 0.35,
    "operational_impact": 0.25,
    "permission_deficit": 0.15,
    "irreversibility": 0.15,
    "uncertainty": 0.10,
}

DEFAULT_ZONE_IMPACTS = {
    "ATC_Radar_Telemetry": 0.95,
    "Runway_Lighting_ICS": 0.92,
    "Baggage_Handling_PLC": 0.80,
    "Access_Control_Biometrics": 0.78,
    "Flight_Info_Display": 0.55,
    "Corporate_Operations": 0.45,
    "Terminal_WiFi": 0.25,
}


@dataclass
class RiskResult:
    threat_severity: float
    prediction_confidence: float
    operational_impact: float
    action_permission_score: float
    action_reversibility: float
    risk_score: float
    risk_category: str
    policy_version_tag: str
    factor_explanations: Dict[str, Any]


def resolve_threat_severity(predicted_class: str, attack_category: Optional[str]) -> float:
    """Map predicted class and attack category to normalized threat severity S in [0, 1]."""
    if predicted_class.upper() == "BENIGN":
        return 0.05
    cat = (attack_category or "MALICIOUS_UNSPECIFIED").upper().strip()
    if cat in ATTACK_SEVERITY_MAP:
        return ATTACK_SEVERITY_MAP[cat]
    for key, val in ATTACK_SEVERITY_MAP.items():
        if key in cat:
            return val
    return 0.75


def recommend_action_for_detection(predicted_class: str, attack_category: Optional[str], airport_zone: str) -> str:
    """Suggest an initial simulated response action based on detection & zone (always subject to Harness)."""
    if predicted_class.upper() == "BENIGN":
        return "LOG_AND_MONITOR"
    cat = (attack_category or "").upper()
    if "PORTSCAN" in cat or "RECON" in cat:
        return "FLAG_SUSPICIOUS_ACTIVITY"
    if "BRUTE" in cat or "PATATOR" in cat:
        return "RESTRICT_TEST_ACCOUNT"
    if "DDOS" in cat or "DOS" in cat:
        return "SIMULATE_BLOCKLIST_ENTRY"
    if "INFILTRATION" in cat or "EXPLOIT" in cat or "BACKDOOR" in cat:
        if airport_zone in ("ATC_Radar_Telemetry", "Runway_Lighting_ICS", "Baggage_Handling_PLC"):
            return "ISOLATE_AIRPORT_SUBSYSTEM_SIM"
        return "SIMULATE_BLOCKLIST_ENTRY"
    return "GENERATE_ALERT"


class RiskAssessmentEngine:
    """
    Computes a transparent, configurable multi-factor risk score:
      R = w_S * S + w_I * I + w_P * P + w_R * (1 - R_rev) + w_U * (1 - C)
    Confidence C is kept distinct from threat severity S and never used alone for decisions.
    """

    def __init__(
        self,
        policy_version_tag: str = "policy-v1.0",
        low_risk_threshold: float = 0.35,
        high_risk_threshold: float = 0.70,
        min_confidence_threshold: float = 0.60,
        weights: Optional[Dict[str, float]] = None,
        zone_impacts: Optional[Dict[str, float]] = None,
        action_policies: Optional[Dict[str, Dict[str, Any]]] = None,
    ):
        self.policy_version_tag = policy_version_tag
        self.low_risk_threshold = low_risk_threshold
        self.high_risk_threshold = high_risk_threshold
        self.min_confidence_threshold = min_confidence_threshold
        self.weights = weights or dict(DEFAULT_WEIGHTS)
        self.zone_impacts = zone_impacts or dict(DEFAULT_ZONE_IMPACTS)
        self.action_policies = action_policies or {}

    def assess(
        self,
        *,
        predicted_class: str,
        attack_category: Optional[str],
        confidence: float,
        airport_zone: str,
        proposed_action: str,
        severity_override: Optional[float] = None,
        impact_override: Optional[float] = None,
    ) -> RiskResult:
        """Compute risk score, risk category, and full factor-by-factor explanation."""
        conf = max(0.0, min(1.0, float(confidence)))
        severity = (
            max(0.0, min(1.0, float(severity_override)))
            if severity_override is not None
            else resolve_threat_severity(predicted_class, attack_category)
        )
        impact = (
            max(0.0, min(1.0, float(impact_override)))
            if impact_override is not None
            else float(self.zone_impacts.get(airport_zone, 0.50))
        )

        act_meta = self.action_policies.get(
            proposed_action,
            {"auto_permitted": False, "reversibility": 0.50, "permission_deficit": 0.60},
        )
        reversibility = max(0.0, min(1.0, float(act_meta.get("reversibility", 0.50))))
        permission_deficit = max(0.0, min(1.0, float(act_meta.get("permission_deficit", 0.60))))
        irreversibility = 1.0 - reversibility
        uncertainty = 1.0 - conf

        w = self.weights
        w_sum = sum(w.values()) or 1.0
        raw_score = (
            w.get("severity", 0.35) * severity
            + w.get("operational_impact", 0.25) * impact
            + w.get("permission_deficit", 0.15) * permission_deficit
            + w.get("irreversibility", 0.15) * irreversibility
            + w.get("uncertainty", 0.10) * uncertainty
        ) / w_sum
        risk_score = round(max(0.0, min(1.0, raw_score)), 6)

        if conf < self.min_confidence_threshold:
            risk_category = "UNCERTAIN"
        elif risk_score < self.low_risk_threshold:
            risk_category = "LOW"
        elif risk_score < self.high_risk_threshold:
            risk_category = "MEDIUM"
        else:
            risk_category = "HIGH"

        explanations = {
            "formula": "R = w_S*S + w_I*I + w_P*P + w_R*(1 - R_rev) + w_U*(1 - C)",
            "weights": w,
            "thresholds": {
                "low_risk_threshold": self.low_risk_threshold,
                "high_risk_threshold": self.high_risk_threshold,
                "min_confidence_threshold": self.min_confidence_threshold,
            },
            "factors": {
                "threat_severity": {
                    "value": round(severity, 4),
                    "reason": f"Derived from predicted class '{predicted_class}' and attack category '{attack_category}'.",
                },
                "prediction_confidence": {
                    "value": round(conf, 4),
                    "uncertainty_penalty": round(uncertainty, 4),
                    "reason": (
                        f"Confidence {conf:.2%} is below minimum threshold {self.min_confidence_threshold:.2%}."
                        if conf < self.min_confidence_threshold
                        else f"Confidence {conf:.2%} meets minimum threshold {self.min_confidence_threshold:.2%}."
                    ),
                },
                "operational_impact": {
                    "value": round(impact, 4),
                    "airport_zone": airport_zone,
                    "reason": f"Criticality of airport cyber-physical zone '{airport_zone}'.",
                },
                "action_permission_deficit": {
                    "value": round(permission_deficit, 4),
                    "proposed_action": proposed_action,
                    "auto_permitted": bool(act_meta.get("auto_permitted", False)),
                    "reason": f"Permission policy requirement for simulated action '{proposed_action}'.",
                },
                "action_reversibility": {
                    "value": round(reversibility, 4),
                    "irreversibility_penalty": round(irreversibility, 4),
                    "reason": f"Reversibility rating of '{proposed_action}' (1.0 = fully reversible).",
                },
            },
        }

        return RiskResult(
            threat_severity=round(severity, 6),
            prediction_confidence=round(conf, 6),
            operational_impact=round(impact, 6),
            action_permission_score=round(permission_deficit, 6),
            action_reversibility=round(reversibility, 6),
            risk_score=risk_score,
            risk_category=risk_category,
            policy_version_tag=self.policy_version_tag,
            factor_explanations=explanations,
        )
