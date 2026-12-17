"""Dataset validation and structured quality reporting."""

import json
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np
import pandas as pd

from ml.dataset.loader import (
    LEAKAGE_AND_ID_COLUMNS,
    build_binary_and_category_targets,
    load_cybersecurity_csv,
)


def validate_dataset(
    file_path: str | Path,
    label_col: Optional[str] = None,
    max_rows: Optional[int] = None,
    save_report_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Run comprehensive quality, integrity, leakage, and imbalance checks on a dataset CSV."""
    df, family, resolved_label = load_cybersecurity_csv(file_path, max_rows=max_rows, label_col=label_col)

    numeric_df = df.select_dtypes(include=[np.number])
    inf_counts = {}
    total_inf = 0
    for col in numeric_df.columns:
        cnt = int(np.isinf(numeric_df[col].to_numpy(dtype=float, na_value=np.nan)).sum())
        if cnt > 0:
            inf_counts[col] = cnt
            total_inf += cnt

    missing_series = df.isna().sum()
    missing_cols = {col: int(cnt) for col, cnt in missing_series.items() if cnt > 0}
    total_missing = int(missing_series.sum())
    duplicate_rows = int(df.duplicated().sum())

    y_binary, attack_cat = build_binary_and_category_targets(df, resolved_label)
    binary_counts = {
        "BENIGN": int((y_binary == 0).sum()),
        "MALICIOUS": int((y_binary == 1).sum()),
    }
    total_rows = len(df)
    benign_pct = round((binary_counts["BENIGN"] / total_rows) * 100.0, 2) if total_rows else 0.0
    malicious_pct = round((binary_counts["MALICIOUS"] / total_rows) * 100.0, 2) if total_rows else 0.0

    min_cls = min(binary_counts["BENIGN"], binary_counts["MALICIOUS"])
    max_cls = max(binary_counts["BENIGN"], binary_counts["MALICIOUS"])
    imbalance_ratio = round(max_cls / min_cls, 3) if min_cls > 0 else None

    attack_dist = {str(k): int(v) for k, v in attack_cat.value_counts().to_dict().items()}
    excluded_leakage_cols = [c for c in df.columns if c in LEAKAGE_AND_ID_COLUMNS]
    constant_cols = [c for c in df.columns if c != resolved_label and df[c].nunique(dropna=False) <= 1]

    warnings = []
    if total_missing > 0:
        warnings.append(f"Detected {total_missing} missing values across {len(missing_cols)} columns.")
    if total_inf > 0:
        warnings.append(f"Detected {total_inf} infinite values across {len(inf_counts)} numeric columns.")
    if duplicate_rows > 0:
        warnings.append(f"Detected {duplicate_rows} exact duplicate rows.")
    if imbalance_ratio and imbalance_ratio > 3.0:
        warnings.append(f"Significant class imbalance detected (ratio {imbalance_ratio}:1).")
    if min_cls == 0:
        warnings.append("Dataset contains only one class; supervised binary training requires both BENIGN and MALICIOUS rows.")

    is_valid = total_rows >= 20 and len(df.columns) >= 4 and min_cls > 0

    report: Dict[str, Any] = {
        "file_name": Path(file_path).name,
        "dataset_family": family,
        "label_column": resolved_label,
        "is_valid_for_training": is_valid,
        "row_count": total_rows,
        "column_count": int(len(df.columns)),
        "numeric_columns_count": int(len(numeric_df.columns)),
        "categorical_columns_count": int(len(df.columns) - len(numeric_df.columns)),
        "missing_values_total": total_missing,
        "missing_columns": missing_cols,
        "infinite_values_total": total_inf,
        "infinite_columns": inf_counts,
        "duplicate_rows": duplicate_rows,
        "constant_columns": constant_cols,
        "excluded_leakage_columns": excluded_leakage_cols,
        "binary_distribution": binary_counts,
        "binary_percentages": {"BENIGN": benign_pct, "MALICIOUS": malicious_pct},
        "imbalance_ratio": imbalance_ratio,
        "attack_category_distribution": attack_dist,
        "warnings": warnings,
        "columns_preview": list(df.columns[:30]),
    }

    if save_report_path:
        out = Path(save_report_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report
