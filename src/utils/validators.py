"""Dataset and input validation utilities for MAILSHIELD.

Treats all incoming files and datasets as untrusted input. Enforces size,
extension, path-safety, schema, label, and content-length constraints while
preserving an auditable record of rejected rows without exposing email bodies.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import pandas as pd

from config import ALLOWED_EMAIL_EXTENSIONS, MAX_UPLOAD_SIZE_BYTES

VALID_LABELS: frozenset[str] = frozenset({"phishing", "legitimate"})
REQUIRED_COLUMNS: tuple[str, ...] = ("email_text", "label")
OPTIONAL_COLUMNS: tuple[str, ...] = ("subject", "sender", "source_dataset")
DEFAULT_MAX_TEXT_LENGTH: int = 500_000
DEFAULT_MAX_DATASET_BYTES: int = 200 * 1024 * 1024  # 200 MB


class ValidationError(ValueError):
    """Raised when a file or dataset fails critical validation checks."""


@dataclass
class ValidationResult:
    """Structured result from dataset validation."""

    valid_df: pd.DataFrame
    summary: dict[str, Any]
    rejected_records: list[dict[str, Any]] = field(default_factory=list)


def validate_file_path(
    file_path: Path | str,
    allowed_extensions: tuple[str, ...] = (".csv",),
    max_size_bytes: int = DEFAULT_MAX_DATASET_BYTES,
    base_dir: Path | None = None,
) -> Path:
    """Validate that a file path exists, is safe, and meets type/size limits."""
    path = Path(file_path).resolve()

    if base_dir is not None:
        resolved_base = Path(base_dir).resolve()
        try:
            path.relative_to(resolved_base)
        except ValueError as exc:
            raise ValidationError(
                f"Path traversal detected: '{path.name}' is outside allowed directory."
            ) from exc

    if not path.exists() or not path.is_file():
        raise ValidationError(f"File not found: '{path.name}'.")

    if path.suffix.lower() not in allowed_extensions:
        raise ValidationError(
            f"Unsupported file extension '{path.suffix}'. Allowed: {allowed_extensions}."
        )

    size_bytes = path.stat().st_size
    if size_bytes == 0:
        raise ValidationError(f"File '{path.name}' is empty (0 bytes).")

    if size_bytes > max_size_bytes:
        raise ValidationError(
            f"File '{path.name}' exceeds maximum allowed size ({max_size_bytes} bytes)."
        )

    return path


def validate_uploaded_email_file(file_path: Path | str) -> Path:
    """Validate an uploaded .txt or .eml email file."""
    return validate_file_path(
        file_path=file_path,
        allowed_extensions=ALLOWED_EMAIL_EXTENSIONS,
        max_size_bytes=MAX_UPLOAD_SIZE_BYTES,
    )


def validate_dataset(
    df: pd.DataFrame,
    max_text_length: int = DEFAULT_MAX_TEXT_LENGTH,
    drop_duplicates: bool = True,
) -> ValidationResult:
    """Validate a standardized email DataFrame and return auditable results.

    Args:
        df: DataFrame expected to contain `email_text` and `label` columns.
        max_text_length: Maximum allowed character length for `email_text`.
        drop_duplicates: Whether to drop exact duplicate `email_text` rows.

    Returns:
        ValidationResult containing `valid_df`, `summary`, and `rejected_records`.
    """
    if not isinstance(df, pd.DataFrame):
        raise ValidationError("Input must be a pandas DataFrame.")

    if df.empty:
        raise ValidationError("Dataset is empty (0 rows).")

    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        raise ValidationError(f"Missing required columns: {missing_cols}.")

    total_records = len(df)
    rejected_records: list[dict[str, Any]] = []
    valid_indices: list[Any] = []

    for idx, row in df.iterrows():
        text_val = row["email_text"]
        label_val = row["label"]

        if pd.isna(text_val) or not isinstance(text_val, str) or not text_val.strip():
            rejected_records.append({"row_index": idx, "reason": "missing_or_empty_email_text"})
            continue

        if len(text_val) > max_text_length:
            rejected_records.append({"row_index": idx, "reason": "exceeds_max_text_length"})
            continue

        if pd.isna(label_val) or not isinstance(label_val, str) or label_val not in VALID_LABELS:
            rejected_records.append({"row_index": idx, "reason": "invalid_label"})
            continue

        valid_indices.append(idx)

    valid_df = df.loc[valid_indices].copy()

    duplicate_count = int(valid_df.duplicated(subset=["email_text"]).sum())
    if drop_duplicates and duplicate_count > 0:
        dup_mask = valid_df.duplicated(subset=["email_text"], keep="first")
        for idx in valid_df.index[dup_mask]:
            rejected_records.append({"row_index": idx, "reason": "duplicate_email_text"})
        valid_df = valid_df.loc[~dup_mask].copy()

    valid_df.reset_index(drop=True, inplace=True)

    missing_values = {
        col: int(df[col].isna().sum()) for col in df.columns if df[col].isna().any()
    }
    class_distribution = (
        valid_df["label"].value_counts().to_dict() if not valid_df.empty else {}
    )

    summary: dict[str, Any] = {
        "total_records": total_records,
        "valid_records": len(valid_df),
        "invalid_records": len(rejected_records),
        "duplicate_records": duplicate_count,
        "missing_values": missing_values,
        "class_distribution": class_distribution,
    }

    return ValidationResult(
        valid_df=valid_df,
        summary=summary,
        rejected_records=rejected_records,
    )
