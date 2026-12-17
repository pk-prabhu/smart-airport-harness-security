"""Leakage-free preprocessing pipeline for cybersecurity network flow datasets."""

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_selection import SelectKBest, VarianceThreshold, f_classif
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

from ml.dataset.loader import (
    LEAKAGE_AND_ID_COLUMNS,
    build_binary_and_category_targets,
    load_cybersecurity_csv,
)


@dataclass
class PreprocessingResult:
    """Outputs and metadata returned by fit_and_preprocess."""

    X_train: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_test: np.ndarray
    attack_train: pd.Series
    attack_test: pd.Series
    selected_feature_names: List[str]
    preprocessor_path: str
    report: Dict[str, Any] = field(default_factory=dict)


class CybersecurityPreprocessor:
    """
    Reproducible, leakage-free preprocessor.
    All stateful transformations (imputation, encoding, variance filtering,
    SelectKBest, and StandardScaler) are fit ONLY on X_train and applied to X_test.
    """

    def __init__(
        self,
        max_features: int = 25,
        test_size: float = 0.2,
        random_seed: int = 42,
        split_strategy: str = "stratified",
    ):
        self.max_features = max_features
        self.test_size = test_size
        self.random_seed = random_seed
        self.split_strategy = split_strategy

        self.raw_feature_columns: List[str] = []
        self.numeric_columns: List[str] = []
        self.categorical_columns: List[str] = []
        self.pipeline: Optional[Pipeline] = None
        self.selected_feature_names: List[str] = []
        self.label_column: str = "Label"
        self.dataset_family: str = "Custom_CSV"

    def _clean_dataframe(
        self,
        df: pd.DataFrame,
        label_col: str,
        drop_duplicates: bool = True,
    ) -> Tuple[pd.DataFrame, Dict[str, int]]:
        """Drop duplicates, exclude leakage/ID columns, and convert infinities to NaN."""
        initial_rows = len(df)
        cleaned = df.copy()

        dup_count = int(cleaned.duplicated().sum())
        if drop_duplicates and dup_count > 0:
            cleaned = cleaned.drop_duplicates().reset_index(drop=True)

        # Exclude target and leakage columns from feature matrix
        excluded = [c for c in cleaned.columns if c in LEAKAGE_AND_ID_COLUMNS or c == label_col]
        # Also guard against secondary label column in UNSW-NB15
        if "attack_cat" in cleaned.columns and "attack_cat" not in excluded:
            excluded.append("attack_cat")
        if "label" in cleaned.columns and "label" not in excluded:
            excluded.append("label")

        feature_cols = [c for c in cleaned.columns if c not in excluded]
        inf_replaced = 0
        for col in feature_cols:
            if pd.api.types.is_numeric_dtype(cleaned[col]):
                arr = cleaned[col].to_numpy(dtype=float, na_value=np.nan)
                inf_mask = np.isinf(arr)
                inf_count = int(inf_mask.sum())
                if inf_count > 0:
                    inf_replaced += inf_count
                    cleaned.loc[inf_mask, col] = np.nan

        stats = {
            "initial_rows": initial_rows,
            "duplicates_removed": dup_count if drop_duplicates else 0,
            "rows_after_cleaning": len(cleaned),
            "inf_values_converted_to_nan": inf_replaced,
            "excluded_columns_count": len(excluded),
        }
        return cleaned, stats

    def fit_transform_split(
        self,
        file_path: str | Path,
        save_dir: str | Path,
        label_col: Optional[str] = None,
        max_rows: Optional[int] = None,
    ) -> PreprocessingResult:
        """Load dataset, split without leakage, fit preprocessing on train, and persist artifacts."""
        df, family, resolved_label = load_cybersecurity_csv(file_path, max_rows=max_rows, label_col=label_col)
        self.dataset_family = family
        self.label_column = resolved_label

        # Preserve timestamp if temporal split requested before cleaning strips it
        timestamp_series = df["Timestamp"].copy() if "Timestamp" in df.columns else None

        cleaned_df, clean_stats = self._clean_dataframe(df, resolved_label, drop_duplicates=True)
        y_binary, attack_cat = build_binary_and_category_targets(cleaned_df, resolved_label)

        excluded_targets = {resolved_label, "attack_cat", "label"} | LEAKAGE_AND_ID_COLUMNS
        self.raw_feature_columns = [c for c in cleaned_df.columns if c not in excluded_targets]

        X_df = cleaned_df[self.raw_feature_columns].copy()
        self.numeric_columns = [c for c in self.raw_feature_columns if pd.api.types.is_numeric_dtype(X_df[c])]
        self.categorical_columns = [c for c in self.raw_feature_columns if c not in self.numeric_columns]

        # Ensure numeric columns are float64 cleanly
        for col in self.numeric_columns:
            X_df[col] = pd.to_numeric(X_df[col], errors="coerce")
        for col in self.categorical_columns:
            X_df[col] = X_df[col].astype(str)

        # Split BEFORE any imputation, scaling, or feature selection (prevents data leakage)
        if self.split_strategy == "temporal" and timestamp_series is not None and len(timestamp_series) == len(X_df):
            order = pd.to_datetime(timestamp_series, errors="coerce").argsort(kind="mergesort")
            split_idx = int(len(X_df) * (1.0 - self.test_size))
            train_idx = order[:split_idx]
            test_idx = order[split_idx:]
            X_train_df, X_test_df = X_df.iloc[train_idx], X_df.iloc[test_idx]
            y_train, y_test = y_binary.iloc[train_idx].to_numpy(), y_binary.iloc[test_idx].to_numpy()
            attack_train, attack_test = attack_cat.iloc[train_idx], attack_cat.iloc[test_idx]
        else:
            stratify_arg = y_binary if y_binary.nunique() > 1 else None
            X_train_df, X_test_df, y_train_s, y_test_s, attack_train, attack_test = train_test_split(
                X_df,
                y_binary,
                attack_cat,
                test_size=self.test_size,
                random_state=self.random_seed,
                stratify=stratify_arg,
            )
            y_train = y_train_s.to_numpy()
            y_test = y_test_s.to_numpy()

        transformers = []
        if self.numeric_columns:
            num_pipe = Pipeline(
                steps=[
                    ("imputer", SimpleImputer(strategy="median")),
                    ("scaler", StandardScaler()),
                ]
            )
            transformers.append(("num", num_pipe, self.numeric_columns))

        if self.categorical_columns:
            cat_pipe = Pipeline(
                steps=[
                    ("imputer", SimpleImputer(strategy="most_frequent")),
                    (
                        "encoder",
                        OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1),
                    ),
                    ("scaler", StandardScaler()),
                ]
            )
            transformers.append(("cat", cat_pipe, self.categorical_columns))

        col_transformer = ColumnTransformer(transformers=transformers, remainder="drop")
        ordered_cols_after_ct = self.numeric_columns + self.categorical_columns

        # Fit column transformer on train first to determine safe k for SelectKBest
        X_train_ct = col_transformer.fit_transform(X_train_df)
        var_selector = VarianceThreshold(threshold=0.0)
        X_train_var = var_selector.fit_transform(X_train_ct)
        surviving_cols = [col for col, keep in zip(ordered_cols_after_ct, var_selector.get_support()) if keep]

        k = min(self.max_features, len(surviving_cols))
        k = max(1, k)
        kbest = SelectKBest(score_func=f_classif, k=k)
        kbest.fit(X_train_var, y_train)
        self.selected_feature_names = [
            col for col, keep in zip(surviving_cols, kbest.get_support()) if keep
        ]

        # Build unified sklearn Pipeline using the already fitted components
        self.pipeline = Pipeline(
            steps=[
                ("columns", col_transformer),
                ("variance", var_selector),
                ("kbest", kbest),
            ]
        )
        # Fit the full pipeline cleanly on X_train_df to guarantee consistent sklearn state
        X_train_out = self.pipeline.fit_transform(X_train_df, y_train)
        X_test_out = self.pipeline.transform(X_test_df)

        # Recompute exact selected names after unified fit
        var_mask = self.pipeline.named_steps["variance"].get_support()
        surv = [c for c, m in zip(ordered_cols_after_ct, var_mask) if m]
        kb_mask = self.pipeline.named_steps["kbest"].get_support()
        self.selected_feature_names = [c for c, m in zip(surv, kb_mask) if m]

        save_root = Path(save_dir)
        save_root.mkdir(parents=True, exist_ok=True)
        preprocessor_path = save_root / f"preprocessor_{family}_{self.random_seed}.joblib"
        joblib.dump(self, preprocessor_path)

        train_benign = int((y_train == 0).sum())
        train_mal = int((y_train == 1).sum())
        test_benign = int((y_test == 0).sum())
        test_mal = int((y_test == 1).sum())

        report = {
            "dataset_family": family,
            "label_column": resolved_label,
            "split_strategy": self.split_strategy,
            "random_seed": self.random_seed,
            "cleaning_stats": clean_stats,
            "raw_feature_count": len(self.raw_feature_columns),
            "selected_feature_count": len(self.selected_feature_names),
            "selected_features": self.selected_feature_names,
            "train_samples": int(len(y_train)),
            "test_samples": int(len(y_test)),
            "class_balance_train": {"BENIGN": train_benign, "MALICIOUS": train_mal},
            "class_balance_test": {"BENIGN": test_benign, "MALICIOUS": test_mal},
            "imbalance_ratio_train": round(max(train_benign, train_mal) / max(min(train_benign, train_mal), 1), 3),
            "preprocessor_path": str(preprocessor_path),
        }

        report_path = save_root / f"preprocessing_report_{family}_{self.random_seed}.json"
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        return PreprocessingResult(
            X_train=X_train_out,
            X_test=X_test_out,
            y_train=y_train,
            y_test=y_test,
            attack_train=attack_train.reset_index(drop=True),
            attack_test=attack_test.reset_index(drop=True),
            selected_feature_names=self.selected_feature_names,
            preprocessor_path=str(preprocessor_path),
            report=report,
        )

    def transform_single(self, feature_dict: Dict[str, Any]) -> np.ndarray:
        """Transform a single event dictionary using the fitted preprocessing pipeline."""
        if self.pipeline is None:
            raise RuntimeError("Preprocessor pipeline has not been fitted or loaded.")

        row: Dict[str, Any] = {}
        for col in self.raw_feature_columns:
            val = feature_dict.get(col, np.nan)
            if col in self.numeric_columns:
                try:
                    fval = float(val) if val is not None else np.nan
                    row[col] = np.nan if np.isinf(fval) else fval
                except (TypeError, ValueError):
                    row[col] = np.nan
            else:
                row[col] = str(val) if val is not None else "unknown"

        df_single = pd.DataFrame([row], columns=self.raw_feature_columns)
        return self.pipeline.transform(df_single)

    def transform_batch(self, df: pd.DataFrame) -> np.ndarray:
        """Transform a batch dataframe using the fitted preprocessing pipeline."""
        if self.pipeline is None:
            raise RuntimeError("Preprocessor pipeline has not been fitted or loaded.")
        aligned = pd.DataFrame(index=df.index)
        for col in self.raw_feature_columns:
            if col in df.columns:
                if col in self.numeric_columns:
                    s = pd.to_numeric(df[col], errors="coerce")
                    s = s.replace([np.inf, -np.inf], np.nan)
                    aligned[col] = s
                else:
                    aligned[col] = df[col].astype(str)
            else:
                aligned[col] = np.nan if col in self.numeric_columns else "unknown"
        return self.pipeline.transform(aligned)

    @classmethod
    def load(cls, path: str | Path) -> "CybersecurityPreprocessor":
        """Load a persisted preprocessor artifact."""
        return joblib.load(path)
