"""Risk-Adaptive Harness Policy Engine — central authority gate between AI and Simulator."""

from dataclasses import dataclass
import uuid
from typing import Any, Dict, Optional

from harness.action_validator import ActionValidator
from harness.permission_checker import PermissionChecker
from harness.risk_engine import RiskResult


@dataclass
class HarnessEvaluation:
    """Authoritative output from the Risk-Adaptive Harness Engine."""

    proposed_action: str
    authority_level: str  # LEVEL_1_LOW, LEVEL_2_MEDIUM, LEVEL_3_HIGH, UNCERTAIN
    decision: str         # PERMIT_SIMULATION, REQUIRE_HUMAN_REVIEW, HOLD_FOR_AUTHORIZATION, REQUEST_INVESTIGATION, DENY
    action_permitted: bool
    requires_human_approval: bool
    required_role: str
    incident_status: str  # AUTO_PERMITTED, PENDING_REVIEW, HELD_FOR_AUTHORIZATION, INVESTIGATION_REQUIRED, DENIED
    rationale: str
    validation_details: Dict[str, Any]
    authorization_token: str


class HarnessPolicyEngine:
    """
    Independent Risk-Adaptive Harness Engine.

    Authority Levels:
      - LEVEL_1_LOW: Low risk, high confidence, explicitly auto-permitted, high reversibility -> PERMIT_SIMULATION
      - LEVEL_2_MEDIUM: Medium risk or non-auto-permitted low risk -> REQUIRE_HUMAN_REVIEW
      - LEVEL_3_HIGH: High risk or critical operational impact (>=0.85) or low reversibility (<0.50) -> HOLD_FOR_AUTHORIZATION
      - UNCERTAIN: Prediction confidence below minimum threshold -> REQUEST_INVESTIGATION (never executes)
    """

    def __init__(
        self,
        action_policies: Dict[str, Dict[str, Any]],
        min_confidence_threshold: float = 0.60,
        high_impact_hold_threshold: float = 0.85,
        min_auto_reversibility: float = 0.70,
    ):
        self.action_policies = action_policies
        self.permission_checker = PermissionChecker(action_policies)
        self.min_confidence_threshold = min_confidence_threshold
        self.high_impact_hold_threshold = high_impact_hold_threshold
        self.min_auto_reversibility = min_auto_reversibility

    def evaluate(
        self,
        *,
        risk: RiskResult,
        proposed_action: str,
        target_entity: str,
    ) -> HarnessEvaluation:
        """Evaluate an AI recommendation through safety validation, permission checks, and adaptive policy."""
        token = uuid.uuid4().hex

        is_valid, val_details = ActionValidator.validate(proposed_action, target_entity)
        if not is_valid:
            return HarnessEvaluation(
                proposed_action=proposed_action,
                authority_level="LEVEL_3_HIGH",
                decision="DENY",
                action_permitted=False,
                requires_human_approval=False,
                required_role="admin",
                incident_status="DENIED",
                rationale=val_details["reason"],
                validation_details=val_details,
                authorization_token=token,
            )

        auto_permitted, required_role, perm_details = self.permission_checker.check_action_policy(proposed_action)
        details = {
            "validation": val_details,
            "permission": perm_details,
            "risk_score": risk.risk_score,
            "risk_category": risk.risk_category,
            "confidence": risk.prediction_confidence,
            "operational_impact": risk.operational_impact,
            "reversibility": risk.action_reversibility,
        }

        # Rule 1: Uncertain predictions must NEVER auto-execute
        if risk.risk_category == "UNCERTAIN" or risk.prediction_confidence < self.min_confidence_threshold:
            return HarnessEvaluation(
                proposed_action=proposed_action,
                authority_level="UNCERTAIN",
                decision="REQUEST_INVESTIGATION",
                action_permitted=False,
                requires_human_approval=True,
                required_role="analyst",
                incident_status="INVESTIGATION_REQUIRED",
                rationale=(
                    f"Model confidence ({risk.prediction_confidence:.2%}) is below policy threshold "
                    f"({self.min_confidence_threshold:.2%}). Autonomous action blocked; investigation requested."
                ),
                validation_details=details,
                authorization_token=token,
            )

        # Rule 2: High risk, critical cyber-physical impact, or low reversibility -> HOLD for elevated authorization
        if (
            risk.risk_category == "HIGH"
            or risk.operational_impact >= self.high_impact_hold_threshold
            or risk.action_reversibility < 0.50
        ):
            elevated_role = "senior_analyst" if required_role == "analyst" else required_role
            return HarnessEvaluation(
                proposed_action=proposed_action,
                authority_level="LEVEL_3_HIGH",
                decision="HOLD_FOR_AUTHORIZATION",
                action_permitted=False,
                requires_human_approval=True,
                required_role=elevated_role,
                incident_status="HELD_FOR_AUTHORIZATION",
                rationale=(
                    f"Held at Authority Level 3 (HIGH): risk={risk.risk_score:.3f} ({risk.risk_category}), "
                    f"impact={risk.operational_impact:.2f}, reversibility={risk.action_reversibility:.2f}. "
                    f"Requires explicit '{elevated_role}' authorization before simulated execution."
                ),
                validation_details=details,
                authorization_token=token,
            )

        # Rule 3: Medium risk OR action lacking autonomous simulation permission -> Human Review
        if (
            risk.risk_category == "MEDIUM"
            or not auto_permitted
            or risk.action_reversibility < self.min_auto_reversibility
        ):
            return HarnessEvaluation(
                proposed_action=proposed_action,
                authority_level="LEVEL_2_MEDIUM",
                decision="REQUIRE_HUMAN_REVIEW",
                action_permitted=False,
                requires_human_approval=True,
                required_role=required_role,
                incident_status="PENDING_REVIEW",
                rationale=(
                    f"Routed to Authority Level 2 (MEDIUM): risk={risk.risk_score:.3f} ({risk.risk_category}), "
                    f"auto_permitted={auto_permitted}. Operator review ('{required_role}') required."
                ),
                validation_details=details,
                authorization_token=token,
            )

        # Rule 4: Low risk, high confidence, explicitly permitted, high reversibility -> Permit Simulation
        return HarnessEvaluation(
            proposed_action=proposed_action,
            authority_level="LEVEL_1_LOW",
            decision="PERMIT_SIMULATION",
            action_permitted=True,
            requires_human_approval=False,
            required_role=required_role,
            incident_status="AUTO_PERMITTED",
            rationale=(
                f"Permitted at Authority Level 1 (LOW): risk={risk.risk_score:.3f}, "
                f"confidence={risk.prediction_confidence:.2%}, reversibility={risk.action_reversibility:.2f}. "
                f"Explicitly authorized low-impact simulated action."
            ),
            validation_details=details,
            authorization_token=token,
        )
