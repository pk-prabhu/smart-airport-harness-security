"""Pydantic request and response schemas for dataset, ML, risk, harness, HITL, simulator, and audit APIs."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DatasetValidateRequest(BaseModel):
    file_path: str
    label_col: Optional[str] = None
    max_rows: Optional[int] = Field(default=None, ge=20)


class SyntheticScenarioRequest(BaseModel):
    n_samples: int = Field(default=1200, ge=100, le=20000)
    seed: int = Field(default=42)
    filename: str = Field(default="synthetic_airport_scenarios.csv")


class TrainModelRequest(BaseModel):
    dataset_path: str
    algorithm: str = Field(default="random_forest")
    dataset_name: str = Field(default="CIC-IDS2017")
    max_features: int = Field(default=25, ge=5, le=80)
    test_size: float = Field(default=0.2, ge=0.1, le=0.4)
    random_seed: int = Field(default=42)
    max_rows: Optional[int] = Field(default=None, ge=50)
    split_strategy: str = Field(default="stratified")
    hyperparameters: Optional[Dict[str, Any]] = None
    set_active: bool = True


class PredictEventRequest(BaseModel):
    airport_zone: str = Field(default="Terminal_WiFi")
    src_ip: Optional[str] = Field(default="192.168.10.45")
    dst_ip: Optional[str] = Field(default="10.20.1.12")
    dst_port: Optional[int] = Field(default=80)
    protocol: Optional[str] = Field(default="TCP")
    dataset_source: str = Field(default="CIC-IDS2017")
    is_synthetic: bool = False
    ground_truth_label: Optional[str] = None
    proposed_action: Optional[str] = None
    auto_execute_if_permitted: bool = True
    features: Dict[str, Any]


class BatchPredictRequest(BaseModel):
    dataset_path: str
    limit: int = Field(default=25, ge=1, le=200)
    default_airport_zone: str = Field(default="Corporate_Operations")
    is_synthetic: bool = False
    auto_execute_if_permitted: bool = True


class RiskCalculateRequest(BaseModel):
    predicted_class: str
    attack_category: Optional[str] = None
    confidence: float = Field(..., ge=0.0, le=1.0)
    airport_zone: str = Field(default="Terminal_WiFi")
    proposed_action: str = Field(default="GENERATE_ALERT")
    severity_override: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    impact_override: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class HarnessEvaluateRequest(BaseModel):
    predicted_class: str
    attack_category: Optional[str] = None
    confidence: float = Field(..., ge=0.0, le=1.0)
    airport_zone: str = Field(default="Terminal_WiFi")
    proposed_action: str = Field(default="GENERATE_ALERT")
    target_entity: str = Field(default="sim://Terminal_WiFi/192.168.10.45")


class PolicyUpdateRequest(BaseModel):
    description: str = Field(default="Updated SOC Harness Policy")
    low_risk_threshold: float = Field(default=0.35, ge=0.05, le=0.90)
    high_risk_threshold: float = Field(default=0.70, ge=0.15, le=0.98)
    min_confidence_threshold: float = Field(default=0.60, ge=0.10, le=0.99)


class HITLDecisionRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=1000)
    escalate_to_role: str = Field(default="senior_analyst")


class SimulatorExecuteRequest(BaseModel):
    incident_id: str
    authorization_token: str
