"""Unit tests for text preprocessing, splitting, and dataset insights."""

import pandas as pd
import pytest

from src.data.preprocessing import (
    compute_dataset_insights,
    compute_normalized_hash,
    deduplicate_near_duplicates,
    extract_urls,
    preprocess_dataframe,
    preprocess_text,
    split_dataset,
)


def test_preprocess_unicode_and_whitespace() -> None:
    raw = "Ｈｅｌｌｏ   world\n\t  URGENT\u00a0action! "
    cleaned = preprocess_text(raw)
    assert cleaned == "Hello world URGENT action!"


def test_preprocess_html_and_url_preservation() -> None:
    raw_html = (
        "<html><body><script>alert('xss')</script>"
        "<p>Please <a href='https://login.example.com/verify'>verify</a> "
        "your account &amp; password.</p></body></html>"
    )
    cleaned = preprocess_text(raw_html)
    assert "alert('xss')" not in cleaned
    assert "https://login.example.com/verify" in cleaned
    assert "verify" in cleaned
    assert "&" in cleaned


def test_extract_urls() -> None:
    text = "Visit https://secure.example.com/login or www.test.org/path."
    urls = extract_urls(text)
    assert len(urls) == 2
    assert "https://secure.example.com/login" in urls


def test_preprocess_dataframe_handles_missing() -> None:
    df = pd.DataFrame(
        {
            "email_text": ["<p>Test</p>", None],
            "subject": [None, "  Subject\nLine  "],
            "label": ["legitimate", "phishing"],
        }
    )
    processed = preprocess_dataframe(df)
    assert processed.loc[0, "email_text"] == "Test"
    assert processed.loc[1, "email_text"] == ""
    assert processed.loc[0, "subject"] == ""
    assert processed.loc[1, "subject"] == "Subject Line"


def test_split_dataset_reproducible_and_stratified() -> None:
    df = pd.DataFrame(
        {
            "email_text": [f"email_{i}" for i in range(20)],
            "label": ["phishing"] * 10 + ["legitimate"] * 10,
        }
    )
    train1, test1, report1 = split_dataset(df, test_size=0.2, random_state=42)
    train2, test2, _ = split_dataset(df, test_size=0.2, random_state=42)

    pd.testing.assert_frame_equal(train1, train2)
    pd.testing.assert_frame_equal(test1, test2)
    assert report1["train_distribution"] == {"phishing": 8, "legitimate": 8}
    assert report1["test_distribution"] == {"phishing": 2, "legitimate": 2}
    assert report1["exact_content_overlap"] == 0


def test_split_dataset_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        split_dataset(pd.DataFrame())


def test_compute_dataset_insights() -> None:
    df = pd.DataFrame(
        {
            "email_text": ["a", "b", "c", "a"],
            "label": ["phishing", "legitimate", "legitimate", "phishing"],
            "source_dataset": ["s1", "s1", "s2", "s1"],
        }
    )
    insights = compute_dataset_insights(df)
    assert insights["total_emails"] == 4
    assert insights["phishing_count"] == 2
    assert insights["legitimate_count"] == 2
    assert insights["class_imbalance_ratio"] == 1.0
    assert insights["duplicate_count"] == 1
    assert insights["source_distribution"] == {"s1": 3, "s2": 1}


def test_near_duplicate_hashing() -> None:
    df = pd.DataFrame(
        {
            "email_text": ["Urgent!  Verify   now", "<p>urgent! verify now</p>", "Unique message"],
            "label": ["phishing", "phishing", "legitimate"],
        }
    )
    assert compute_normalized_hash(df.loc[0, "email_text"]) == compute_normalized_hash(
        df.loc[1, "email_text"]
    )
    deduped, removed = deduplicate_near_duplicates(df)
    assert removed == 1
    assert len(deduped) == 2
