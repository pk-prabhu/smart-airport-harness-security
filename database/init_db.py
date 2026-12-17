"""Database initialization, schema creation, and default seed script."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.config import get_settings
from backend.database import ACTIVE_DB_BACKEND, SessionLocal, init_tables
from backend.models.orm import PolicyVersion, User
from backend.services.auth_service import hash_password
from backend.services.audit_service import record_audit_event


DEFAULT_POLICY_WEIGHTS = {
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

DEFAULT_ACTION_POLICIES = {
    "LOG_AND_MONITOR": {
        "auto_permitted": True,
        "reversibility": 1.00,
        "permission_deficit": 0.00,
        "required_role": "analyst",
        "description": "Passive event logging and SOC watchlist tagging.",
    },
    "GENERATE_ALERT": {
        "auto_permitted": True,
        "reversibility": 0.95,
        "permission_deficit": 0.05,
        "required_role": "analyst",
        "description": "Generate an isolated SOC alert record.",
    },
    "FLAG_SUSPICIOUS_ACTIVITY": {
        "auto_permitted": True,
        "reversibility": 0.90,
        "permission_deficit": 0.10,
        "required_role": "analyst",
        "description": "Flag source IP or flow for continuous monitoring.",
    },
    "SIMULATE_BLOCKLIST_ENTRY": {
        "auto_permitted": False,
        "reversibility": 0.65,
        "permission_deficit": 0.55,
        "required_role": "analyst",
        "description": "Add simulated IP/flow blocklist entry in local simulator only.",
    },
    "RESTRICT_TEST_ACCOUNT": {
        "auto_permitted": False,
        "reversibility": 0.50,
        "permission_deficit": 0.75,
        "required_role": "senior_analyst",
        "description": "Simulate temporary account restriction in sandboxed test directory.",
    },
    "ISOLATE_AIRPORT_SUBSYSTEM_SIM": {
        "auto_permitted": False,
        "reversibility": 0.25,
        "permission_deficit": 0.95,
        "required_role": "senior_analyst",
        "description": "Simulated cyber-physical subsystem isolation; always requires explicit HITL approval.",
    },
}

DEMO_USERS = [
    ("admin", "admin@smartairport.local", "Airport SOC Administrator", "Admin@123", "admin"),
    ("senior_ops", "senior@smartairport.local", "Senior Cyber-Physical Analyst", "Senior@123", "senior_analyst"),
    ("analyst1", "analyst@smartairport.local", "SOC Tier-1 Analyst", "Analyst@123", "analyst"),
    ("viewer1", "viewer@smartairport.local", "Airport Security Auditor", "Viewer@123", "viewer"),
]


def seed_defaults() -> None:
    """Create tables and seed default users and policy_v1.0 if missing."""
    settings = get_settings()
    init_tables()
    db = SessionLocal()
    try:
        for username, email, full_name, pwd, role in DEMO_USERS:
            exists = db.query(User).filter(User.username == username).first()
            if not exists:
                db.add(
                    User(
                        username=username,
                        email=email,
                        full_name=full_name,
                        hashed_password=hash_password(pwd),
                        role=role,
                        is_active=True,
                    )
                )

        policy = db.query(PolicyVersion).filter(PolicyVersion.version_tag == "policy-v1.0").first()
        if not policy:
            db.add(
                PolicyVersion(
                    version_tag="policy-v1.0",
                    description="Default Smart Airport Risk-Adaptive Harness Policy v1.0",
                    low_risk_threshold=settings.LOW_RISK_THRESHOLD,
                    high_risk_threshold=settings.HIGH_RISK_THRESHOLD,
                    min_confidence_threshold=settings.MIN_CONFIDENCE_THRESHOLD,
                    weights_json=DEFAULT_POLICY_WEIGHTS,
                    zone_impact_json=DEFAULT_ZONE_IMPACTS,
                    action_policies_json=DEFAULT_ACTION_POLICIES,
                    is_active=True,
                )
            )
        db.commit()

        record_audit_event(
            db,
            event_type="SYSTEM_INITIALIZED",
            component="database",
            action="INIT_DB",
            outcome="SUCCESS",
            details={"db_backend": ACTIVE_DB_BACKEND, "policy_version": "policy-v1.0"},
        )
    finally:
        db.close()


if __name__ == "__main__":
    seed_defaults()
    print(f"Database initialized successfully using backend: {ACTIVE_DB_BACKEND}")
