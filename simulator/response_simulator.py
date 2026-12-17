"""
Isolated Response Simulator — strictly local, non-destructive security action simulation.

SAFETY GUARANTEE:
- Never connects to real airport networks, firewalls, ATC, baggage, or access-control systems.
- Never executes OS-level network blocks or real account disabling.
- Refuses execution unless authorized by a verified HarnessDecision (and HumanReview if required).
"""

from datetime import datetime, timezone
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from backend.models.orm import HarnessDecision, HumanReview, NetworkEvent, ResponseAction, User
from backend.services.audit_service import record_audit_event
from harness.action_validator import ActionValidator


class SimulatorAuthorizationError(Exception):
    """Raised when someone attempts to execute the simulator without valid Harness authorization."""

    def __init__(self, message: str, status_code: int = 403):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class ResponseSimulator:
    """Executes safe, database-recorded simulated security responses after Harness verification."""

    @staticmethod
    def execute_authorized_action(
        db: Session,
        *,
        incident_id: str,
        authorization_token: str,
        actor: Optional[User] = None,
    ) -> ResponseAction:
        """
        Execute a simulated response ONLY if the HarnessDecision grants permission and
        any required HITL review has been APPROVED.
        """
        harness_decision = (
            db.query(HarnessDecision)
            .filter(HarnessDecision.incident_id == incident_id)
            .first()
        )
        if not harness_decision:
            raise SimulatorAuthorizationError(
                f"Harness decision not found for incident '{incident_id}'. Direct simulation blocked.",
                status_code=404,
            )

        if harness_decision.authorization_token != authorization_token:
            record_audit_event(
                db,
                event_type="SIMULATOR_BYPASS_BLOCKED",
                incident_id=incident_id,
                user=actor,
                component="simulator",
                action="EXECUTE_SIMULATION",
                outcome="DENIED",
                details={"reason": "Invalid Harness authorization token"},
            )
            raise SimulatorAuthorizationError(
                "Invalid Harness authorization token. Unauthorized execution blocked.",
                status_code=403,
            )

        if not harness_decision.action_permitted:
            record_audit_event(
                db,
                event_type="SIMULATOR_EXECUTION_BLOCKED",
                incident_id=incident_id,
                user=actor,
                component="simulator",
                action=harness_decision.proposed_action,
                outcome="HELD",
                details={
                    "reason": "Action not permitted by Harness",
                    "decision": harness_decision.decision,
                    "incident_status": harness_decision.incident_status,
                },
            )
            raise SimulatorAuthorizationError(
                f"Action '{harness_decision.proposed_action}' is NOT permitted "
                f"(status={harness_decision.incident_status}, decision={harness_decision.decision}).",
                status_code=403,
            )

        if harness_decision.requires_human_approval:
            review = (
                db.query(HumanReview)
                .filter(HumanReview.harness_decision_id == harness_decision.id)
                .first()
            )
            if not review or review.status != "APPROVED":
                status_str = review.status if review else "MISSING_REVIEW"
                record_audit_event(
                    db,
                    event_type="SIMULATOR_HITL_GATE_BLOCKED",
                    incident_id=incident_id,
                    user=actor,
                    component="simulator",
                    action=harness_decision.proposed_action,
                    outcome="DENIED",
                    details={"review_status": status_str},
                )
                raise SimulatorAuthorizationError(
                    f"Human approval required before execution (current review status: {status_str}).",
                    status_code=403,
                )

        # Look up network event for simulated target context
        net_event = (
            db.query(NetworkEvent)
            .filter(NetworkEvent.incident_id == incident_id)
            .first()
        )
        target_entity = (
            f"sim://{net_event.airport_zone}/{net_event.src_ip or 'flow-node'}"
            if net_event
            else f"sim://airport-sandbox/{incident_id}"
        )

        is_valid, val_details = ActionValidator.validate(harness_decision.proposed_action, target_entity)
        if not is_valid:
            raise SimulatorAuthorizationError(val_details["reason"], status_code=400)

        sim_outcome = _simulate_local_effect(harness_decision.proposed_action, target_entity, incident_id)
        authorized_by = actor.username if actor else ("harness_auto" if not harness_decision.requires_human_approval else "hitl_approved")

        action_record = ResponseAction(
            incident_id=incident_id,
            harness_decision_id=harness_decision.id,
            action_type=harness_decision.proposed_action,
            target_entity=target_entity,
            execution_mode="SIMULATION_ONLY",
            status="EXECUTED",
            authorized_by=authorized_by,
            details_json=sim_outcome,
            executed_at=datetime.now(timezone.utc),
        )
        harness_decision.incident_status = "SIMULATED_RESPONSE_EXECUTED"

        db.add(action_record)
        db.commit()
        db.refresh(action_record)

        record_audit_event(
            db,
            event_type="SIMULATOR_ACTION_EXECUTED",
            incident_id=incident_id,
            user=actor,
            actor_username=authorized_by,
            component="simulator",
            action=harness_decision.proposed_action,
            outcome="SUCCESS",
            details={
                "target_entity": target_entity,
                "execution_mode": "SIMULATION_ONLY",
                "simulation_summary": sim_outcome["summary"],
            },
        )
        return action_record


def _simulate_local_effect(action_type: str, target_entity: str, incident_id: str) -> Dict[str, Any]:
    """Generate deterministic local-only simulation payload without touching external systems."""
    descriptions = {
        "LOG_AND_MONITOR": f"Recorded passive telemetry event for {target_entity} in local simulation ledger.",
        "GENERATE_ALERT": f"Created simulated SOC alert ticket for {target_entity} (Incident {incident_id}).",
        "FLAG_SUSPICIOUS_ACTIVITY": f"Added {target_entity} to simulated watchlist in local SQL store.",
        "SIMULATE_BLOCKLIST_ENTRY": f"Recorded simulated blocklist entry for {target_entity}; no firewall modified.",
        "RESTRICT_TEST_ACCOUNT": f"Marked sandbox test identity associated with {target_entity} as restricted in simulator.",
        "ISOLATE_AIRPORT_SUBSYSTEM_SIM": f"Simulated logical quarantine state for {target_entity} in isolated digital twin.",
    }
    return {
        "simulation_only": True,
        "external_infra_touched": False,
        "action_type": action_type,
        "target_entity": target_entity,
        "summary": descriptions.get(action_type, f"Simulated {action_type} on {target_entity}."),
    }
