"""Dataset API router: CSV upload, validation, preview, statistics, and explicit synthetic scenarios."""

from pathlib import Path
from typing import Optional
import shutil

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database import get_db
from backend.dependencies import get_current_active_user, require_role
from backend.models.orm import User
from backend.schemas.pipeline import DatasetValidateRequest, SyntheticScenarioRequest
from backend.services.audit_service import record_audit_event
from ml.dataset.loader import load_cybersecurity_csv
from ml.dataset.synthetic_demo import generate_synthetic_airport_scenarios
from ml.dataset.validator import validate_dataset

router = APIRouter(prefix="/api/dataset", tags=["Dataset Management"])


def _resolve_safe_dataset_path(file_path: str) -> Path:
    settings = get_settings()
    candidate = Path(file_path)
    if not candidate.is_absolute():
        candidate = (Path.cwd() / candidate).resolve()
    else:
        candidate = candidate.resolve()
    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Dataset file not found: {file_path}")
    # Ensure access stays inside project workspace data directories
    allowed_roots = [
        settings.DATA_RAW_DIR.resolve(),
        settings.DATA_PROCESSED_DIR.resolve(),
        settings.DATA_SCENARIOS_DIR.resolve(),
    ]
    if not any(root == candidate or root in candidate.parents for root in allowed_roots):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dataset path must be located inside data/raw, data/processed, or data/scenarios.",
        )
    return candidate


@router.get("/list")
def list_datasets(current_user: User = Depends(get_current_active_user)):
    """List CSV files available in data/raw and data/scenarios."""
    settings = get_settings()
    files = []
    for folder, tag in [(settings.DATA_RAW_DIR, "raw_public"), (settings.DATA_SCENARIOS_DIR, "synthetic_scenario")]:
        if folder.exists():
            for f in sorted(folder.glob("*.csv")):
                files.append(
                    {
                        "name": f.name,
                        "category": tag,
                        "relative_path": str(f.relative_to(Path.cwd())).replace("\\", "/"),
                        "size_bytes": f.stat().st_size,
                    }
                )
    return {"datasets": files}


@router.post("/upload")
def upload_csv_dataset(
    file: UploadFile = File(...),
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """Upload a cybersecurity CSV file to data/raw/ and return initial validation summary."""
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .csv files are supported.")

    settings = get_settings()
    safe_name = Path(file.filename).name
    dest = settings.DATA_RAW_DIR / safe_name

    with dest.open("wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    try:
        report = validate_dataset(dest, max_rows=50000)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"CSV validation error: {exc}")

    record_audit_event(
        db,
        event_type="DATASET_UPLOADED",
        component="dataset",
        action="UPLOAD_CSV",
        outcome="SUCCESS",
        user=current_user,
        details={"file_name": safe_name, "row_count": report["row_count"], "family": report["dataset_family"]},
    )
    return {
        "message": "Dataset uploaded successfully.",
        "relative_path": str(dest.relative_to(Path.cwd())).replace("\\", "/"),
        "validation_report": report,
    }


@router.post("/generate-synthetic-scenarios")
def create_synthetic_scenarios(
    payload: SyntheticScenarioRequest,
    current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    """Generate explicitly labeled synthetic benchmark scenarios in data/scenarios/."""
    settings = get_settings()
    safe_name = Path(payload.filename).name
    if not safe_name.endswith(".csv"):
        safe_name += ".csv"
    dest = settings.DATA_SCENARIOS_DIR / safe_name

    df = generate_synthetic_airport_scenarios(
        n_samples=payload.n_samples,
        seed=payload.seed,
        output_path=dest,
    )
    report = validate_dataset(dest)

    record_audit_event(
        db,
        event_type="SYNTHETIC_SCENARIOS_GENERATED",
        component="dataset",
        action="GENERATE_SCENARIOS",
        outcome="SUCCESS",
        user=current_user,
        details={"file_name": safe_name, "rows": len(df), "seed": payload.seed, "is_synthetic": True},
    )
    return {
        "message": "Explicitly labeled synthetic scenarios generated.",
        "is_synthetic": True,
        "relative_path": str(dest.relative_to(Path.cwd())).replace("\\", "/"),
        "validation_report": report,
    }


@router.post("/validate")
def validate_dataset_endpoint(
    payload: DatasetValidateRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Run full validation and class imbalance report on an existing CSV dataset."""
    path = _resolve_safe_dataset_path(payload.file_path)
    try:
        report = validate_dataset(path, label_col=payload.label_col, max_rows=payload.max_rows)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    record_audit_event(
        db,
        event_type="DATASET_VALIDATED",
        component="dataset",
        action="VALIDATE_CSV",
        outcome="SUCCESS" if report["is_valid_for_training"] else "WARNING",
        user=current_user,
        details={"file_name": path.name, "is_valid": report["is_valid_for_training"]},
    )
    return report


@router.get("/preview")
def preview_dataset(
    file_path: str = Query(...),
    rows: int = Query(default=20, ge=1, le=200),
    current_user: User = Depends(get_current_active_user),
):
    """Preview sample rows from a dataset CSV."""
    path = _resolve_safe_dataset_path(file_path)
    df, family, label_col = load_cybersecurity_csv(path, max_rows=rows)
    # Replace NaN/inf for clean JSON serialization
    preview_df = df.replace([float("inf"), float("-inf")], None).where(df.notna(), None)
    return {
        "file_name": path.name,
        "dataset_family": family,
        "label_column": label_col,
        "columns": list(preview_df.columns),
        "rows": preview_df.to_dict(orient="records"),
    }


@router.get("/stats")
def dataset_statistics(
    file_path: str = Query(...),
    max_rows: Optional[int] = Query(default=50000, ge=20),
    current_user: User = Depends(get_current_active_user),
):
    """Return validation and descriptive summary statistics for a dataset."""
    path = _resolve_safe_dataset_path(file_path)
    report = validate_dataset(path, max_rows=max_rows)
    df, _, _ = load_cybersecurity_csv(path, max_rows=max_rows)
    num_df = df.select_dtypes(include=["number"])
    desc = {}
    if not num_df.empty:
        summary = num_df.iloc[:, :12].describe().replace([float("inf"), float("-inf")], None)
        desc = summary.fillna(0.0).round(4).to_dict()
    return {
        "validation_report": report,
        "numeric_summary_preview": desc,
    }
