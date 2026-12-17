"""Machine Learning API router: training, model persistence, evaluation comparison, and inference."""

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database import get_db
from backend.dependencies import get_current_active_user, require_role
from backend.models.orm import ModelMetric, ModelVersion, User
from backend.schemas.pipeline import BatchPredictRequest, PredictEventRequest, TrainModelRequest
from backend.services.audit_service import record_audit_event
from backend.services.pipeline_service import (
    get_active_model_and_preprocessor,
    process_network_event_pipeline,
)
from ml.dataset.loader import load_cybersecurity_csv
from ml.training.trainer import SUPPORTED_ALGORITHMS, train_and_evaluate_model

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])


def _resolve_dataset(file_path: str) -> Path:
    candidate = Path(file_path)
    if not candidate.is_absolute():
        candidate = (Path.cwd() / candidate).resolve()
    if not candidate.exists():
        raise HTTPException(status_code=404, detail=f"Dataset file not found: {file_path}")
    return candidate


@router.post("/train")
def train_model_endpoint(
    payload: TrainModelRequest,
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """Train Decision Tree, Random Forest, or XGBoost with leakage-free preprocessing and save metrics."""
    if payload.algorithm.lower() not in SUPPORTED_ALGORITHMS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported algorithm '{payload.algorithm}'. Choose from {SUPPORTED_ALGORITHMS}.",
        )

    dataset_path = _resolve_dataset(payload.dataset_path)
    settings = get_settings()

    try:
        res = train_and_evaluate_model(
            dataset_path=dataset_path,
            algorithm=payload.algorithm,
            save_dir=settings.SAVED_MODELS_DIR,
            dataset_name=payload.dataset_name,
            max_features=payload.max_features,
            test_size=payload.test_size,
            random_seed=payload.random_seed,
            max_rows=payload.max_rows,
            split_strategy=payload.split_strategy,
            hyperparameters=payload.hyperparameters,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Training failed: {exc}")

    if payload.set_active:
        db.query(ModelVersion).update({ModelVersion.is_active: False})

    mv = ModelVersion(
        version_tag=res["version_tag"],
        algorithm=res["algorithm"],
        dataset_name=res["dataset_name"],
        feature_count=res["feature_count"],
        class_labels_json=res["class_labels"],
        hyperparameters_json=res["hyperparameters"],
        model_path=res["model_path"],
        preprocessor_path=res["preprocessor_path"],
        is_active=payload.set_active,
    )
    db.add(mv)
    db.flush()

    m = res["metrics"]
    metric_row = ModelMetric(
        model_version_id=mv.id,
        split_name="test",
        sample_count=m["sample_count"],
        accuracy=m["accuracy"],
        precision=m["precision"],
        recall=m["recall"],
        f1_score=m["f1_score"],
        false_positive_rate=m["false_positive_rate"],
        roc_auc=m["roc_auc"],
        confusion_matrix_json=m["confusion_matrix"],
        classification_report_json=m["classification_report"],
        feature_importance_json=m["feature_importance"],
    )
    db.add(metric_row)
    db.commit()

    record_audit_event(
        db,
        event_type="MODEL_TRAINED",
        component="ml",
        action="TRAIN_MODEL",
        outcome="SUCCESS",
        user=current_user,
        details={
            "version_tag": res["version_tag"],
            "algorithm": res["algorithm"],
            "accuracy": m["accuracy"],
            "f1_score": m["f1_score"],
            "roc_auc": m["roc_auc"],
        },
    )
    return res


@router.get("/models")
def list_models(
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """List all persisted ML model versions and their evaluation metrics."""
    rows = db.query(ModelVersion).order_by(ModelVersion.created_at.desc()).all()
    items = []
    for mv in rows:
        latest_metric = (
            db.query(ModelMetric)
            .filter(ModelMetric.model_version_id == mv.id)
            .order_by(ModelMetric.evaluated_at.desc())
            .first()
        )
        items.append(
            {
                "id": mv.id,
                "version_tag": mv.version_tag,
                "algorithm": mv.algorithm,
                "dataset_name": mv.dataset_name,
                "feature_count": mv.feature_count,
                "class_labels": mv.class_labels_json,
                "is_active": mv.is_active,
                "created_at": mv.created_at,
                "metrics": (
                    {
                        "sample_count": latest_metric.sample_count,
                        "accuracy": latest_metric.accuracy,
                        "precision": latest_metric.precision,
                        "recall": latest_metric.recall,
                        "f1_score": latest_metric.f1_score,
                        "false_positive_rate": latest_metric.false_positive_rate,
                        "roc_auc": latest_metric.roc_auc,
                        "confusion_matrix": latest_metric.confusion_matrix_json,
                        "feature_importance": latest_metric.feature_importance_json,
                    }
                    if latest_metric
                    else None
                ),
            }
        )
    return {"models": items}


@router.post("/load/{version_tag}")
def activate_model(
    version_tag: str,
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """Set a persisted model version as the active inference model."""
    mv = db.query(ModelVersion).filter(ModelVersion.version_tag == version_tag).first()
    if not mv:
        raise HTTPException(status_code=404, detail=f"Model version '{version_tag}' not found.")

    db.query(ModelVersion).update({ModelVersion.is_active: False})
    mv.is_active = True
    db.commit()

    record_audit_event(
        db,
        event_type="MODEL_ACTIVATED",
        component="ml",
        action="LOAD_MODEL",
        outcome="SUCCESS",
        user=current_user,
        details={"version_tag": version_tag},
    )
    return {"message": f"Model '{version_tag}' is now active."}


@router.get("/compare")
def compare_models(
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Compare evaluation metrics across all trained models."""
    rows = (
        db.query(ModelVersion, ModelMetric)
        .join(ModelMetric, ModelVersion.id == ModelMetric.model_version_id)
        .order_by(ModelMetric.f1_score.desc())
        .all()
    )
    comparison = [
        {
            "version_tag": mv.version_tag,
            "algorithm": mv.algorithm,
            "dataset_name": mv.dataset_name,
            "is_active": mv.is_active,
            "accuracy": mm.accuracy,
            "precision": mm.precision,
            "recall": mm.recall,
            "f1_score": mm.f1_score,
            "false_positive_rate": mm.false_positive_rate,
            "roc_auc": mm.roc_auc,
            "sample_count": mm.sample_count,
            "confusion_matrix": mm.confusion_matrix_json,
            "feature_importance": mm.feature_importance_json,
        }
        for mv, mm in rows
    ]
    return {"comparison": comparison}


@router.post("/predict")
def predict_and_evaluate_event(
    payload: PredictEventRequest,
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """Run ML threat detection + Risk Assessment + Harness evaluation (+ optional Level-1 simulation)."""
    try:
        return process_network_event_pipeline(
            db,
            features=payload.features,
            airport_zone=payload.airport_zone,
            src_ip=payload.src_ip,
            dst_ip=payload.dst_ip,
            dst_port=payload.dst_port,
            protocol=payload.protocol,
            dataset_source=payload.dataset_source,
            is_synthetic=payload.is_synthetic,
            ground_truth_label=payload.ground_truth_label,
            proposed_action_override=payload.proposed_action,
            auto_execute_if_permitted=payload.auto_execute_if_permitted,
            actor=current_user,
            include_shap=True,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/batch-predict")
def batch_predict_from_csv(
    payload: BatchPredictRequest,
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """Run a bounded batch of CSV rows through ML -> Risk -> Harness -> HITL/Simulator."""
    path = _resolve_dataset(payload.dataset_path)
    df, family, label_col = load_cybersecurity_csv(path, max_rows=payload.limit)

    try:
        artifacts = get_active_model_and_preprocessor(db)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    results = []
    for idx, row in df.iterrows():
        row_dict = row.replace([float("inf"), float("-inf")], None).where(row.notna(), None).to_dict()
        zone = str(row_dict.get("airport_zone") or payload.default_airport_zone)
        gt = str(row_dict.get(label_col)) if label_col in row_dict else None
        is_syn = bool(row_dict.get("is_synthetic", payload.is_synthetic))
        dst_port_val = row_dict.get("Destination Port") or row_dict.get("dport")
        try:
            dst_port_int = int(float(dst_port_val)) if dst_port_val is not None else 80
        except (TypeError, ValueError):
            dst_port_int = 80

        res = process_network_event_pipeline(
            db,
            features=row_dict,
            airport_zone=zone,
            src_ip=f"10.10.{idx % 250}.{(idx * 7) % 250 + 1}",
            dst_ip=f"172.16.1.{(idx % 20) + 10}",
            dst_port=dst_port_int,
            protocol="TCP",
            dataset_source=family,
            is_synthetic=is_syn,
            ground_truth_label=gt,
            proposed_action_override=None,
            auto_execute_if_permitted=payload.auto_execute_if_permitted,
            actor=current_user,
            loaded_artifacts=artifacts,
            include_shap=(idx < 10),  # compute full SHAP on first 10 rows for speed
        )
        results.append(res)

    return {"processed_count": len(results), "incidents": results}
