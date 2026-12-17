"""ML model training, persistence, loading, and inference service."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from ml.evaluation.evaluator import evaluate_binary_classifier, explain_single_prediction_shap
from ml.preprocessing.pipeline import CybersecurityPreprocessor


SUPPORTED_ALGORITHMS = ("decision_tree", "random_forest", "xgboost")


def build_estimator(algorithm: str, random_seed: int = 42, params: Optional[Dict[str, Any]] = None) -> tuple[Any, Dict[str, Any]]:
    """Instantiate a supported ML classifier with reproducible random state."""
    algo = algorithm.lower().strip()
    custom = params or {}

    if algo == "decision_tree":
        hp = {
            "max_depth": int(custom.get("max_depth", 12)),
            "min_samples_split": int(custom.get("min_samples_split", 5)),
            "class_weight": "balanced",
            "random_state": random_seed,
        }
        return DecisionTreeClassifier(**hp), hp

    if algo == "random_forest":
        hp = {
            "n_estimators": int(custom.get("n_estimators", 120)),
            "max_depth": int(custom.get("max_depth", 16)),
            "min_samples_split": int(custom.get("min_samples_split", 4)),
            "class_weight": "balanced",
            "n_jobs": -1,
            "random_state": random_seed,
        }
        return RandomForestClassifier(**hp), hp

    if algo == "xgboost":
        hp = {
            "n_estimators": int(custom.get("n_estimators", 120)),
            "max_depth": int(custom.get("max_depth", 6)),
            "learning_rate": float(custom.get("learning_rate", 0.1)),
            "subsample": float(custom.get("subsample", 0.9)),
            "colsample_bytree": float(custom.get("colsample_bytree", 0.9)),
            "eval_metric": "logloss",
            "random_state": random_seed,
            "n_jobs": -1,
        }
        return XGBClassifier(**hp), hp

    raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose from {SUPPORTED_ALGORITHMS}.")


class ModelBundle:
    """Persisted bundle containing binary classifier, optional attack-category classifier, and metadata."""

    def __init__(
        self,
        version_tag: str,
        algorithm: str,
        dataset_name: str,
        binary_model: Any,
        feature_names: List[str],
        preprocessor_path: str,
        hyperparameters: Dict[str, Any],
        category_model: Optional[Any] = None,
        category_encoder: Optional[LabelEncoder] = None,
        class_labels: Optional[List[str]] = None,
    ):
        self.version_tag = version_tag
        self.algorithm = algorithm
        self.dataset_name = dataset_name
        self.binary_model = binary_model
        self.feature_names = feature_names
        self.preprocessor_path = preprocessor_path
        self.hyperparameters = hyperparameters
        self.category_model = category_model
        self.category_encoder = category_encoder
        self.class_labels = class_labels or ["BENIGN", "MALICIOUS"]

    def save(self, directory: str | Path) -> str:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{self.version_tag}.joblib"
        joblib.dump(self, path)
        return str(path)

    @classmethod
    def load(cls, path: str | Path) -> "ModelBundle":
        return joblib.load(path)


def train_and_evaluate_model(
    dataset_path: str | Path,
    algorithm: str,
    save_dir: str | Path,
    dataset_name: str = "CIC-IDS2017",
    max_features: int = 25,
    test_size: float = 0.2,
    random_seed: int = 42,
    max_rows: Optional[int] = None,
    split_strategy: str = "stratified",
    hyperparameters: Optional[Dict[str, Any]] = None,
    version_tag: Optional[str] = None,
) -> Dict[str, Any]:
    """End-to-end leakage-free preprocessing, training, evaluation, and artifact persistence."""
    preprocessor = CybersecurityPreprocessor(
        max_features=max_features,
        test_size=test_size,
        random_seed=random_seed,
        split_strategy=split_strategy,
    )
    prep_res = preprocessor.fit_transform_split(
        file_path=dataset_path,
        save_dir=save_dir,
        max_rows=max_rows,
    )

    binary_model, resolved_hp = build_estimator(algorithm, random_seed=random_seed, params=hyperparameters)
    binary_model.fit(prep_res.X_train, prep_res.y_train)

    metrics = evaluate_binary_classifier(
        binary_model,
        prep_res.X_test,
        prep_res.y_test,
        prep_res.selected_feature_names,
    )

    # Optional multiclass attack-category classifier when >= 2 malicious categories exist
    mal_mask_train = prep_res.y_train == 1
    unique_attack_cats = sorted(prep_res.attack_train[mal_mask_train].unique().tolist())
    category_model = None
    category_encoder = None
    class_labels = ["BENIGN", "MALICIOUS"]

    if len(unique_attack_cats) >= 2:
        category_encoder = LabelEncoder()
        y_cat_train = category_encoder.fit_transform(prep_res.attack_train[mal_mask_train])
        cat_est, _ = build_estimator("random_forest" if algorithm == "xgboost" else algorithm, random_seed=random_seed)
        cat_est.fit(prep_res.X_train[mal_mask_train], y_cat_train)
        category_model = cat_est
        class_labels = ["BENIGN"] + list(category_encoder.classes_)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    resolved_tag = version_tag or f"{algorithm}_{dataset_name.lower().replace('-', '_')}_{ts}"

    bundle = ModelBundle(
        version_tag=resolved_tag,
        algorithm=algorithm.lower().strip(),
        dataset_name=dataset_name,
        binary_model=binary_model,
        feature_names=prep_res.selected_feature_names,
        preprocessor_path=prep_res.preprocessor_path,
        hyperparameters=resolved_hp,
        category_model=category_model,
        category_encoder=category_encoder,
        class_labels=class_labels,
    )
    model_path = bundle.save(save_dir)

    metrics_file = Path(save_dir) / f"metrics_{resolved_tag}.json"
    metrics_file.write_text(
        json.dumps(
            {
                "version_tag": resolved_tag,
                "algorithm": algorithm,
                "dataset_name": dataset_name,
                "preprocessing": prep_res.report,
                "metrics": metrics,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    return {
        "version_tag": resolved_tag,
        "algorithm": algorithm.lower().strip(),
        "dataset_name": dataset_name,
        "model_path": model_path,
        "preprocessor_path": prep_res.preprocessor_path,
        "feature_count": len(prep_res.selected_feature_names),
        "selected_features": prep_res.selected_feature_names,
        "class_labels": class_labels,
        "hyperparameters": resolved_hp,
        "preprocessing_report": prep_res.report,
        "metrics": metrics,
    }


def predict_single_event(
    bundle: ModelBundle,
    preprocessor: CybersecurityPreprocessor,
    raw_features: Dict[str, Any],
    include_shap: bool = True,
) -> Dict[str, Any]:
    """Run inference on a single network event without triggering any response action."""
    X_vec = preprocessor.transform_single(raw_features)
    pred_bin = int(bundle.binary_model.predict(X_vec)[0])

    if hasattr(bundle.binary_model, "predict_proba"):
        probs = bundle.binary_model.predict_proba(X_vec)[0]
        confidence = float(probs[pred_bin])
        malicious_prob = float(probs[1]) if len(probs) > 1 else float(pred_bin)
    else:
        confidence = 1.0
        malicious_prob = float(pred_bin)

    predicted_class = "MALICIOUS" if pred_bin == 1 else "BENIGN"
    attack_category = "BENIGN"
    if pred_bin == 1:
        if bundle.category_model is not None and bundle.category_encoder is not None:
            cat_idx = int(bundle.category_model.predict(X_vec)[0])
            attack_category = str(bundle.category_encoder.inverse_transform([cat_idx])[0])
        else:
            attack_category = "MALICIOUS_UNSPECIFIED"

    top_features = {
        fname: raw_features.get(fname, None)
        for fname in bundle.feature_names[:10]
    }
    shap_info = (
        explain_single_prediction_shap(bundle.binary_model, X_vec, bundle.feature_names)
        if include_shap
        else None
    )

    return {
        "predicted_class": predicted_class,
        "attack_category": attack_category,
        "confidence": round(confidence, 6),
        "malicious_probability": round(malicious_prob, 6),
        "model_version": bundle.version_tag,
        "top_features": top_features,
        "shap_explanation": shap_info,
    }
