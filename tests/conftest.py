"""Pytest fixtures providing isolated test database, FastAPI TestClient, and sample dataset."""

import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.database import Base, get_db
from backend.main import create_app
from backend.models.orm import PolicyVersion, User
from backend.services.auth_service import hash_password
from database.init_db import (
    DEFAULT_ACTION_POLICIES,
    DEFAULT_POLICY_WEIGHTS,
    DEFAULT_ZONE_IMPACTS,
)
from ml.dataset.synthetic_demo import generate_synthetic_airport_scenarios


@pytest.fixture(scope="session")
def test_dataset_path(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("test_data")
    p = d / "test_scenarios.csv"
    generate_synthetic_airport_scenarios(n_samples=300, seed=42, output_path=p)
    return p


@pytest.fixture()
def db_session(tmp_path):
    db_file = tmp_path / "test_airport_sec.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    session = TestingSession()
    # Seed users across all 4 roles
    users = [
        User(username="admin", email="admin@test.local", full_name="Admin", hashed_password=hash_password("Admin@123"), role="admin"),
        User(username="senior_ops", email="senior@test.local", full_name="Senior", hashed_password=hash_password("Senior@123"), role="senior_analyst"),
        User(username="analyst1", email="analyst@test.local", full_name="Analyst", hashed_password=hash_password("Analyst@123"), role="analyst"),
        User(username="viewer1", email="viewer@test.local", full_name="Viewer", hashed_password=hash_password("Viewer@123"), role="viewer"),
    ]
    session.add_all(users)
    session.add(
        PolicyVersion(
            version_tag="policy-v1.0",
            description="Test Policy",
            low_risk_threshold=0.35,
            high_risk_threshold=0.70,
            min_confidence_threshold=0.60,
            weights_json=DEFAULT_POLICY_WEIGHTS,
            zone_impact_json=DEFAULT_ZONE_IMPACTS,
            action_policies_json=DEFAULT_ACTION_POLICIES,
            is_active=True,
        )
    )
    session.commit()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture()
def client(db_session):
    app = create_app()

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]
