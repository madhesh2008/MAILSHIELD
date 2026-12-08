"""Unit tests for dataset loading and validation."""

from pathlib import Path
import pandas as pd
import pytest

from src.data.loader import DatasetLoadError, load_csv_dataset, normalize_label
from src.utils.validators import ValidationError, validate_dataset, validate_file_path


def test_validate_dataset_valid() -> None:
    df = pd.DataFrame(
        {
            "email_text": ["Verify your account now", "Meeting at 3pm tomorrow"],
            "label": ["phishing", "legitimate"],
            "subject": ["Urgent", "Schedule"],
            "sender": ["alert@bad.example", "colleague@company.example"],
            "source_dataset": ["test", "test"],
        }
    )
    result = validate_dataset(df)
    assert result.summary["total_records"] == 2
    assert result.summary["valid_records"] == 2
    assert result.summary["invalid_records"] == 0
    assert result.summary["class_distribution"] == {"phishing": 1, "legitimate": 1}


def test_validate_dataset_missing_required_columns() -> None:
    df = pd.DataFrame({"subject": ["Hello"], "label": ["legitimate"]})
    with pytest.raises(ValidationError, match="Missing required columns"):
        validate_dataset(df)


def test_validate_dataset_empty() -> None:
    df = pd.DataFrame(columns=["email_text", "label"])
    with pytest.raises(ValidationError, match="empty"):
        validate_dataset(df)


def test_validate_dataset_invalid_labels_and_missing_text() -> None:
    df = pd.DataFrame(
        {
            "email_text": ["Valid phishing", "", None, "Unknown label text"],
            "label": ["phishing", "legitimate", "phishing", "maybe_spam"],
        }
    )
    result = validate_dataset(df)
    assert result.summary["valid_records"] == 1
    assert result.summary["invalid_records"] == 3
    reasons = [r["reason"] for r in result.rejected_records]
    assert "missing_or_empty_email_text" in reasons
    assert "invalid_label" in reasons


def test_validate_dataset_duplicates_and_large_input() -> None:
    df = pd.DataFrame(
        {
            "email_text": ["Duplicate body", "Duplicate body", "x" * 1000],
            "label": ["phishing", "phishing", "legitimate"],
        }
    )
    result = validate_dataset(df, max_text_length=500, drop_duplicates=True)
    assert result.summary["valid_records"] == 1
    assert result.summary["duplicate_records"] == 1
    reasons = [r["reason"] for r in result.rejected_records]
    assert "duplicate_email_text" in reasons
    assert "exceeds_max_text_length" in reasons


def test_validate_file_path_errors(tmp_path: Path) -> None:
    missing = tmp_path / "missing.csv"
    with pytest.raises(ValidationError, match="File not found"):
        validate_file_path(missing)

    bad_ext = tmp_path / "notes.exe"
    bad_ext.write_text("dummy", encoding="utf-8")
    with pytest.raises(ValidationError, match="Unsupported file extension"):
        validate_file_path(bad_ext, allowed_extensions=(".csv",))

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    with pytest.raises(ValidationError, match="empty"):
        validate_file_path(empty_csv)


def test_load_csv_dataset_with_mapping_and_encoding(tmp_path: Path) -> None:
    csv_path = tmp_path / "sample.csv"
    csv_path.write_text(
        "Email Text,Email Type\n"
        "Click http://phish.example to reset,Phishing Email\n"
        "Quarterly report attached,Safe Email\n",
        encoding="cp1252",
    )
    df, meta = load_csv_dataset(
        csv_path,
        column_mapping={"Email Text": "email_text", "Email Type": "label"},
        source_name="test_corpus",
        base_dir=tmp_path,
    )
    assert meta["source_dataset"] == "test_corpus"
    assert list(df["label"]) == ["phishing", "legitimate"]
    assert "subject" in df.columns
    assert "sender" in df.columns


def test_load_csv_dataset_invalid_path(tmp_path: Path) -> None:
    with pytest.raises(DatasetLoadError):
        load_csv_dataset(tmp_path / "nonexistent.csv", base_dir=tmp_path)


def test_normalize_label_rejects_unknown() -> None:
    assert normalize_label("Phishing Email") == "phishing"
    assert normalize_label("Safe Email") == "legitimate"
    assert normalize_label("ambiguous_category") is None
