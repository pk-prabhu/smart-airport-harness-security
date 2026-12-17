"""Action validator preventing unsafe, real-infrastructure, or malformed actions."""

from typing import Any, Dict, Tuple


SAFE_SIMULATED_ACTIONS = {
    "LOG_AND_MONITOR",
    "GENERATE_ALERT",
    "FLAG_SUSPICIOUS_ACTIVITY",
    "SIMULATE_BLOCKLIST_ENTRY",
    "RESTRICT_TEST_ACCOUNT",
    "ISOLATE_AIRPORT_SUBSYSTEM_SIM",
}

FORBIDDEN_REAL_INFRA_KEYWORDS = (
    "iptables",
    "netsh",
    "firewall_cmd",
    "shutdown_runway",
    "disable_atc",
    "kill_plc",
    "real_block",
    "production_ad",
    "ssh_exec",
)


class ActionValidator:
    """Validates proposed response actions against strict simulation-only safety invariants."""

    @staticmethod
    def validate(proposed_action: str, target_entity: str) -> Tuple[bool, Dict[str, Any]]:
        action_clean = (proposed_action or "").strip()
        target_clean = (target_entity or "").strip()

        if not action_clean or action_clean not in SAFE_SIMULATED_ACTIONS:
            return False, {
                "valid": False,
                "reason": f"Proposed action '{action_clean}' is not in the permitted simulation-only action catalog.",
            }

        lowered_target = target_clean.lower()
        for forbidden in FORBIDDEN_REAL_INFRA_KEYWORDS:
            if forbidden in lowered_target or forbidden in action_clean.lower():
                return False, {
                    "valid": False,
                    "reason": f"Safety invariant violation: forbidden real-infrastructure keyword '{forbidden}' detected.",
                }

        if not target_clean:
            return False, {"valid": False, "reason": "Target entity identifier cannot be empty."}

        return True, {
            "valid": True,
            "simulation_only_verified": True,
            "validated_action": action_clean,
            "validated_target": target_clean,
        }
