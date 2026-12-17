"""HITL approval manager enforcing RBAC, duplicate-prevention, and hold invariants."""

from datetime import datetime, timezone
from typing import Dict, Any
from sqlalchemy.orm import Session

from backend.models.orm import HarnessDecision, HumanReview, User
from backend.services.audit_service import record_audit_event
from harness.permission_checker import PermissionChecker


class HITLDecisionError(Exception):
    """Domain exception for invalid HITL operations."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class ApprovalManager:
    """Processes human operator Approve, Reject, and Escalate actions with strict validation."""

    FINAL_STATES = {"APPROVED", "REJECTED"}

    @classmethod
    def decide(
        cls,
        db: Session,
        *,
        incident_id: str,
        operator: User,
        action: str,
        reason: str,
        escalate_to_role: str = "senior_analyst",
    ) -> Dict[str, Any]:
        clean_action = action.upper().strip()
        if clean_action not in ("APPROVE", "REJECT", "ESCALATE"):
            raise HITLDecisionError(f"Unsupported HITL action '{action}'.", status_code=400)

        if not reason or len(reason.strip()) < 3:
            raise HITLDecisionError("A decision reason of at least 3 characters is required.", status_code=400)

        review = db.query(HumanReview).filter(HumanReview.incident_id == incident_id).first()
        if not review:
            raise HITLDecisionError(f"No HITL review record found for incident '{incident_id}'.", status_code=404)

        harness_decision = (
            db.query(HarnessDecision)
            .filter(HarnessDecision.id == review.harness_decision_id)
            .first()
        )
        if not harness_decision:
            raise HITLDecisionError("Associated Harness decision not found.", status_code=404)

        # Prevent duplicate final decisions
        if review.status in cls.FINAL_STATES:
            record_audit_event(
                db,
                event_type="HITL_DUPLICATE_ATTEMPT",
                incident_id=incident_id,
                user=operator,
                component="hitl",
                action=clean_action,
                outcome="DENIED",
                details={"current_status": review.status, "attempted_action": clean_action},
            )
            raise HITLDecisionError(
                f"Duplicate decision blocked: incident '{incident_id}' is already '{review.status}'.",
                status_code=409,
            )

        # Validate operator role permissions
        required_role = review.escalated_to_role or harness_decision.required_role
        if clean_action in ("APPROVE", "REJECT") and not PermissionChecker.user_can_authorize(
            operator.role, required_role
        ):
            record_audit_event(
                db,
                event_type="HITL_UNAUTHORIZED_ATTEMPT",
                incident_id=incident_id,
                user=operator,
                component="hitl",
                action=clean_action,
                outcome="DENIED",
                details={"operator_role": operator.role, "required_role": required_role},
            )
            raise HITLDecisionError(
                f"Unauthorized: role '{operator.role}' cannot {clean_action.lower()} an incident requiring '{required_role}'.",
                status_code=403,
            )

        # Viewers cannot even escalate
        if operator.role.lower() == "viewer":
            raise HITLDecisionError("Viewers have read-only access and cannot submit HITL decisions.", status_code=403)

        now = datetime.now(timezone.utc)
        review.reviewer_id = operator.id
        review.reviewer_username = operator.username
        review.decision_reason = reason.strip()
        review.decided_at = now

        if clean_action == "APPROVE":
            review.status = "APPROVED"
            harness_decision.action_permitted = True
            harness_decision.incident_status = "APPROVED_BY_HUMAN"
        elif clean_action == "REJECT":
            review.status = "REJECTED"
            harness_decision.action_permitted = False
            harness_decision.incident_status = "REJECTED_BY_HUMAN"
        elif clean_action == "ESCALATE":
            target_role = escalate_to_role if escalate_to_role in ("senior_analyst", "admin") else "senior_analyst"
            review.status = "ESCALATED"
            review.escalated_to_role = target_role
            harness_decision.action_permitted = False
            harness_decision.required_role = target_role
            harness_decision.incident_status = "ESCALATED"

        db.commit()
        db.refresh(review)
        db.refresh(harness_decision)

        record_audit_event(
            db,
            event_type=f"HITL_{review.status}",
            incident_id=incident_id,
            user=operator,
            component="hitl",
            action=clean_action,
            outcome="SUCCESS",
            details={
                "review_status": review.status,
                "incident_status": harness_decision.incident_status,
                "action_permitted": harness_decision.action_permitted,
                "reason": review.decision_reason,
                "escalated_to_role": review.escalated_to_role,
            },
        )

        return {
            "incident_id": incident_id,
            "review_status": review.status,
            "incident_status": harness_decision.incident_status,
            "action_permitted": harness_decision.action_permitted,
            "reviewer_username": operator.username,
            "decision_reason": review.decision_reason,
            "escalated_to_role": review.escalated_to_role,
            "decided_at": review.decided_at,
        }
