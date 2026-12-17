"""Model evaluation metrics, feature importance, and SHAP explainability."""

from typing import Any, Dict, List, Optional
import numpy as np
import shap
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_binary_classifier(
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: List[str],
) -> Dict[str, Any]:
    """Compute genuine classification metrics, FPR, ROC-AUC, confusion matrix, and feature importance."""
    y_pred = model.predict(X_test)
    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_test)
        y_prob_pos = proba[:, 1] if proba.shape[1] > 1 else proba[:, 0]
    else:
        y_prob_pos = y_pred.astype(float)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = round(fp / (fp + tn), 6) if (fp + tn) > 0 else 0.0

    try:
        roc_auc = round(float(roc_auc_score(y_test, y_prob_pos)), 6) if len(np.unique(y_test)) > 1 else None
    except Exception:
        roc_auc = None

    cls_report = classification_report(
        y_test,
        y_pred,
        target_names=["BENIGN", "MALICIOUS"],
        output_dict=True,
        zero_division=0,
    )

    importances = {}
    if hasattr(model, "feature_importances_"):
        raw_imp = model.feature_importances_
        pairs = sorted(zip(feature_names, [float(v) for v in raw_imp]), key=lambda x: x[1], reverse=True)
        importances = {name: round(val, 6) for name, val in pairs}

    return {
        "sample_count": int(len(y_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 6),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 6),
        "false_positive_rate": fpr,
        "roc_auc": roc_auc,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp, "matrix": cm.tolist()},
        "classification_report": cls_report,
        "feature_importance": importances,
    }


def explain_single_prediction_shap(
    model: Any,
    X_single: np.ndarray,
    feature_names: List[str],
    top_k: int = 8,
) -> Dict[str, Any]:
    """Compute local SHAP feature attributions for a single prediction using TreeExplainer."""
    try:
        explainer = shap.TreeExplainer(model)
        shap_vals = explainer.shap_values(X_single)

        # Handle different SHAP output formats across tree models & versions
        if isinstance(shap_vals, list):
            # Binary list: [class0_arr, class1_arr]
            arr = np.asarray(shap_vals[1] if len(shap_vals) > 1 else shap_vals[0])[0]
        else:
            arr = np.asarray(shap_vals)
            if arr.ndim == 3:
                # (n_samples, n_features, n_classes)
                cls_idx = 1 if arr.shape[2] > 1 else 0
                arr = arr[0, :, cls_idx]
            elif arr.ndim == 2:
                arr = arr[0]

        contributions = [
            {
                "feature": fname,
                "shap_value": round(float(sval), 6),
                "abs_impact": round(abs(float(sval)), 6),
                "scaled_value": round(float(X_single[0, idx]), 4),
            }
            for idx, (fname, sval) in enumerate(zip(feature_names, arr))
        ]
        contributions.sort(key=lambda d: d["abs_impact"], reverse=True)
        return {
            "method": "SHAP_TreeExplainer",
            "top_contributions": contributions[:top_k],
        }
    except Exception as exc:
        # Fallback to global feature importances if SHAP fails for an exotic estimator
        imp = getattr(model, "feature_importances_", None)
        fallback = []
        if imp is not None:
            for idx, (fname, weight) in enumerate(zip(feature_names, imp)):
                fallback.append(
                    {
                        "feature": fname,
                        "shap_value": round(float(weight), 6),
                        "abs_impact": round(float(weight), 6),
                        "scaled_value": round(float(X_single[0, idx]), 4),
                    }
                )
            fallback.sort(key=lambda d: d["abs_impact"], reverse=True)
        return {
            "method": "FeatureImportanceFallback",
            "note": str(exc),
            "top_contributions": fallback[:top_k],
        }
