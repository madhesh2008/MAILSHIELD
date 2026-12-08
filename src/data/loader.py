"""Dataset loading and schema normalization for MAILSHIELD."""

from pathlib import Path
from typing import Any
import pandas as pd

from src.utils.validators import ValidationError, validate_file_path

STANDARD_COLUMNS: tuple[str, ...] = (
    "email_text",
    "subject",
    "sender",
    "label",
    "source_dataset",
)

DEFAULT_ENCODINGS: tuple[str, ...] = ("utf-8", "utf-8-sig", "cp1252", "latin-1")

PHISHING_ALIASES: frozenset[str] = frozenset(
    {"phishing", "phishing email", "1", "1.0", "true", "malicious"}
)
LEGITIMATE_ALIASES: frozenset[str] = frozenset(
    {"legitimate", "safe", "safe email", "ham", "0", "0.0", "false", "benign"}
)


class DatasetLoadError(Exception):
    """Raised when a dataset file cannot be loaded or parsed."""


def normalize_label(raw_label: Any) -> str | None:
    """Normalize known label representations to 'phishing' or 'legitimate'.

    Returns None for unknown or ambiguous labels rather than guessing.
    """
    if pd.isna(raw_label):
        return None
    normalized = str(raw_label).strip().lower()
    if normalized in PHISHING_ALIASES:
        return "phishing"
    if normalized in LEGITIMATE_ALIASES:
        return "legitimate"
    return None


def _read_csv_with_fallback(
    path: Path,
    encodings: tuple[str, ...] = DEFAULT_ENCODINGS,
    max_rows: int | None = None,
) -> tuple[pd.DataFrame, str]:
    """Read a CSV file safely, trying common encodings."""
    last_error: Exception | None = None
    for enc in encodings:
        try:
            df = pd.read_csv(path, encoding=enc, nrows=max_rows)
            return df, enc
        except UnicodeDecodeError as exc:
            last_error = exc
            continue
        except (pd.errors.EmptyDataError, pd.errors.ParserError) as exc:
            raise DatasetLoadError(f"Malformed CSV in '{path.name}': {exc}") from exc

    raise DatasetLoadError(
        f"Unable to decode '{path.name}' with encodings {encodings}."
    ) from last_error


def load_csv_dataset(
    file_path: Path | str,
    column_mapping: dict[str, str] | None = None,
    source_name: str | None = None,
    base_dir: Path | None = None,
    max_rows: int | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load a CSV dataset and normalize it into the standard MAILSHIELD schema.

    Args:
        file_path: Path to the CSV file.
        column_mapping: Optional mapping from source column names to standard names
            (`email_text`, `subject`, `sender`, `label`).
        source_name: Identifier for the dataset provenance; defaults to file stem.
        base_dir: Optional root directory to enforce path-traversal protection.
        max_rows: Optional cap on number of rows to read.

    Returns:
        Tuple of (normalized DataFrame, metadata dict).
    """
    try:
        validated_path = validate_file_path(
            file_path=file_path,
            allowed_extensions=(".csv",),
            base_dir=base_dir,
        )
    except ValidationError as exc:
        raise DatasetLoadError(str(exc)) from exc

    df, used_encoding = _read_csv_with_fallback(validated_path, max_rows=max_rows)

    if df.empty:
        raise DatasetLoadError(f"Dataset '{validated_path.name}' contains 0 rows.")

    if column_mapping:
        df = df.rename(columns=column_mapping)

    dataset_source = source_name or validated_path.stem

    for optional_col in ("subject", "sender"):
        if optional_col not in df.columns:
            df[optional_col] = ""
        else:
            df[optional_col] = df[optional_col].fillna("").astype(str)

    if "label" in df.columns:
        df["label"] = df["label"].apply(normalize_label)

    df["source_dataset"] = dataset_source

    ordered_cols = [c for c in STANDARD_COLUMNS if c in df.columns]
    extra_cols = [c for c in df.columns if c not in STANDARD_COLUMNS]
    df = df[ordered_cols + extra_cols]

    metadata: dict[str, Any] = {
        "file_name": validated_path.name,
        "source_dataset": dataset_source,
        "encoding": used_encoding,
        "raw_row_count": len(df),
        "columns": list(df.columns),
    }

    return df, metadata
