"""Unit tests for email_analyzer and history services."""

from pathlib import Path
import pandas as pd
import pytest

from src.models.trainer import train_and_compare_models
from src.services.email_analyzer import (
    EmailAnalysisError,
    analyze_email,
    parse_uploaded_email_bytes,
)
from src.services.history import HistoryService


def test_history_crud_and_corruption_handling(tmp_path: Path) -> None:
    hist_file = tmp_path / "history.json"
    service = HistoryService(history_path=hist_file, max_records=5)

    r1 = service.add_record(
        predicted_label="phishing",
        confidence=0.91,
        model_name="logistic_regression",
        subject="Urgent: Verify your account",
        sender="Security <alert@bad.example>",
        url_count=1,
        suspicious_indicator_total=3,
    )
    assert len(service.get_records()) == 1
    assert r1["sender_domain"] == "bad.example"

    assert len(service.get_records(label_filter="phishing")) == 1
    assert len(service.get_records(label_filter="legitimate")) == 0
    assert len(service.get_records(search_query="bad.example")) == 1

    assert service.delete_record(r1["analysis_id"]) is True
    assert service.delete_record("nonexistent") is False
    assert len(service.get_records()) == 0

    # Corruption handling
    hist_file.write_text("{corrupted json", encoding="utf-8")
    assert service.get_records() == []

    service.add_record("legitimate", 0.88, "nb")
    service.clear_history()
    assert service.get_records() == []


def test_email_analyzer_model_unavailable_and_validation(tmp_path: Path) -> None:
    empty_models = tmp_path / "models"
    empty_models.mkdir()
    hist = HistoryService(history_path=tmp_path / "hist.json")

    res = analyze_email(
        email_text="Click https://login.example.com/verify immediately!",
        subject="Urgent",
        sender="alert@example.com",
        models_dir=empty_models,
        history_service=hist,
    )
    assert res["analysis_status"] == "model_unavailable"
    assert res["prediction"] is None
    assert res["url_indicators"]["url_count"] == 1.0
    assert len(hist.get_records()) == 1

    with pytest.raises(EmailAnalysisError):
        analyze_email(email_text="   ", models_dir=empty_models)


def test_email_analyzer_with_test_fixture_model(tmp_path: Path) -> None:
    df = pd.DataFrame(
        {
            "email_text": [
                f"URGENT: Verify account http://192.168.1.{i}/login" for i in range(1, 11)
            ]
            + [f"Team meeting notes #{i}" for i in range(1, 11)],
            "label": ["phishing"] * 10 + ["legitimate"] * 10,
        }
    )
    models_dir = tmp_path / "models"
    train_and_compare_models(
        df, min_records=10, min_df=1, save_best=True, models_dir=models_dir
    )

    res = analyze_email(
        email_text="URGENT: Verify account http://192.168.1.50/login",
        models_dir=models_dir,
    )
    assert res["analysis_status"] == "success"
    assert res["predicted_label"] in {"phishing", "legitimate"}


def test_parse_uploaded_email_bytes() -> None:
    txt_parsed = parse_uploaded_email_bytes("sample.txt", b"Hello world")
    assert txt_parsed["email_text"] == "Hello world"

    eml_bytes = (
        b"From: sender@example.com\r\n"
        b"Subject: Test Subject\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Body content here."
    )
    eml_parsed = parse_uploaded_email_bytes("sample.eml", eml_bytes)
    assert eml_parsed["subject"] == "Test Subject"
    assert eml_parsed["sender"] == "sender@example.com"
    assert "Body content here." in eml_parsed["email_text"]

    with pytest.raises(EmailAnalysisError):
        parse_uploaded_email_bytes("malware.exe", b"MZ...")
