"""Dataset loading utilities for CIC-IDS2017, UNSW-NB15, and custom cybersecurity CSVs."""

from pathlib import Path
from typing import Optional, Tuple
import pandas as pd


KNOWN_LABEL_COLUMNS = ("Label", "label", "attack_cat", "Attack_Category", "target", "class")

# Identifier / leakage-prone columns excluded from model training features
LEAKAGE_AND_ID_COLUMNS = {
    "Flow ID",
    "Source IP",
    "Src IP",
    "Destination IP",
    "Dst IP",
    "Timestamp",
    "timestamp",
    "id",
    "ID",
    "incident_id",
    "SimillarHTTP",
    "is_synthetic",
    "dataset_source",
    "airport_zone",
}


def detect_dataset_family(columns: list[str]) -> str:
    """Heuristically identify dataset family (CIC-IDS2017, UNSW-NB15, or Generic)."""
    col_set = {c.strip() for c in columns}
    if "Flow Duration" in col_set and ("Destination Port" in col_set or "Dst Port" in col_set):
        return "CIC-IDS2017"
    if "dur" in col_set and "proto" in col_set and ("attack_cat" in col_set or "label" in col_set):
        return "UNSW-NB15"
    return "Custom_CSV"


def detect_label_column(df: pd.DataFrame, preferred: Optional[str] = None) -> str:
    """Locate the target label column in the dataframe."""
    if preferred and preferred in df.columns:
        return preferred
    for candidate in KNOWN_LABEL_COLUMNS:
        if candidate in df.columns:
            return candidate
    raise ValueError(
        f"Could not detect target label column. Expected one of {KNOWN_LABEL_COLUMNS}. "
        f"Available columns: {list(df.columns)[:15]}..."
    )


def load_cybersecurity_csv(
    file_path: str | Path,
    max_rows: Optional[int] = None,
    label_col: Optional[str] = None,
) -> Tuple[pd.DataFrame, str, str]:
    """Load a cybersecurity CSV, normalize whitespace in headers, and detect dataset family & label column."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    df = pd.read_csv(path, nrows=max_rows, low_memory=False)
    df.columns = [str(col).strip() for col in df.columns]

    family = detect_dataset_family(list(df.columns))
    resolved_label = detect_label_column(df, preferred=label_col)

    # Normalize string labels
    if df[resolved_label].dtype == object:
        df[resolved_label] = df[resolved_label].astype(str).str.strip()

    return df, family, resolved_label


def build_binary_and_category_targets(
    df: pd.DataFrame,
    label_col: str,
) -> Tuple[pd.Series, Optional[pd.Series]]:
    """
    Create binary target (0 = BENIGN, 1 = MALICIOUS) and optional multiclass attack category series.
    Handles CIC-IDS2017 ('BENIGN' vs attack names) and UNSW-NB15 (0/1 or 'Normal' vs attack_cat).
    """
    raw = df[label_col]

    # Numeric 0/1 label (e.g., UNSW-NB15 'label')
    if pd.api.types.is_numeric_dtype(raw):
        y_binary = (raw.fillna(0).astype(int) != 0).astype(int)
        if "attack_cat" in df.columns and label_col != "attack_cat":
            attack_cat = df["attack_cat"].fillna("Normal").astype(str).str.strip()
        else:
            attack_cat = y_binary.map({0: "BENIGN", 1: "MALICIOUS"})
        return y_binary, attack_cat

    # String labels (CIC-IDS2017 'BENIGN' or UNSW-NB15 'Normal')
    normalized = raw.fillna("BENIGN").astype(str).str.strip()
    benign_tokens = {"benign", "normal", "0", "legitimate"}
    y_binary = (~normalized.str.lower().isin(benign_tokens)).astype(int)
    attack_cat = normalized.where(y_binary == 1, "BENIGN")
    return y_binary, attack_cat
