"""Centralized audit logging and report export service."""

import csv
import io
import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.models.orm import AuditLog, User


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    component: str,
    action: str,
    outcome: str,
    details: Optional[Dict[str, Any]] = None,
    incident_id: Optional[str] = None,
    user: Optional[User] = None,
    actor_username: Optional[str] = None,
    commit: bool = True,
) -> AuditLog:
    """Write a structured audit record to audit_logs."""
    resolved_actor = actor_username or (user.username if user else "system")
    entry = AuditLog(
        event_type=event_type,
        incident_id=incident_id,
        user_id=user.id if user else None,
        actor_username=resolved_actor,
        component=component,
        action=action,
        outcome=outcome,
        details_json=details or {},
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def export_audit_logs_csv(logs: List[AuditLog]) -> str:
    """Serialize audit log rows into CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "created_at", "event_type", "incident_id", "actor_username", "component", "action", "outcome", "details_json"]
    )
    for log in logs:
        writer.writerow(
            [
                log.id,
                log.created_at.isoformat() if log.created_at else "",
                log.event_type,
                log.incident_id or "",
                log.actor_username,
                log.component,
                log.action,
                log.outcome,
                json.dumps(log.details_json or {}),
            ]
        )
    return output.getvalue()
