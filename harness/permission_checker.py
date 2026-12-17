"""Permission checker enforcing role-based and action-level Harness rules."""

from typing import Any, Dict, Tuple


ROLE_LEVELS = {
    "viewer": 1,
    "analyst": 2,
    "senior_analyst": 3,
    "admin": 4,
}


class PermissionChecker:
    """Evaluates whether an action is pre-authorized for simulation or requires human role approval."""

    def __init__(self, action_policies: Dict[str, Dict[str, Any]]):
        self.action_policies = action_policies

    def check_action_policy(self, proposed_action: str) -> Tuple[bool, str, Dict[str, Any]]:
        """Check if proposed_action exists in the safe policy catalog and whether auto-execution is allowed."""
        if proposed_action not in self.action_policies:
            return False, "senior_analyst", {
                "known_action": False,
                "auto_permitted": False,
                "reason": f"Unknown action '{proposed_action}' is denied autonomous execution.",
            }
        meta = self.action_policies[proposed_action]
        return bool(meta.get("auto_permitted", False)), str(meta.get("required_role", "analyst")), {
            "known_action": True,
            "auto_permitted": bool(meta.get("auto_permitted", False)),
            "reversibility": float(meta.get("reversibility", 0.5)),
            "required_role": str(meta.get("required_role", "analyst")),
        }

    @staticmethod
    def user_can_authorize(user_role: str, required_role: str) -> bool:
        """Verify that a human operator's role meets or exceeds required_role (viewers can never authorize)."""
        u_lvl = ROLE_LEVELS.get((user_role or "").lower(), 0)
        r_lvl = ROLE_LEVELS.get((required_role or "").lower(), 99)
        if u_lvl <= ROLE_LEVELS["viewer"]:
            return False
        return u_lvl >= r_lvl
