"""Unit tests for text, URL, email, and integrated feature engineering."""

import pandas as pd
from scipy.sparse import issparse

from src.features.email_features import (
    build_feature_pipeline,
    extract_email_features,
)
from src.features.text_features import (
    build_tfidf_vectorizer,
    count_suspicious_indicators,
    extract_text_statistics,
)
from src.features.url_features import (
    analyze_single_url,
    extract_url_features,
    extract_urls_from_text,
)


def test_text_statistics_and_edge_cases() -> None:
    empty_stats = extract_text_statistics("")
    assert empty_stats["char_count"] == 0.0
    assert empty_stats["word_count"] == 0.0

    normal = extract_text_statistics("Hello team, meeting at 10am! Are you ready?")
    assert normal["word_count"] == 8.0
    assert normal["exclamation_count"] == 1.0
    assert normal["question_count"] == 1.0
    assert normal["digit_ratio"] > 0.0
    assert normal["uppercase_ratio"] > 0.0

    unicode_stats = extract_text_statistics("Café résumé — urgent!")
    assert unicode_stats["word_count"] >= 3.0


def test_suspicious_language_indicators() -> None:
    text = "URGENT: Immediate action required. Verify your account or it will be suspended."
    counts = count_suspicious_indicators(text)
    assert counts["ind_urgency"] >= 2
    assert counts["ind_credential_requests"] >= 1
    assert counts["ind_account_suspension"] >= 1
    assert counts["suspicious_indicator_total"] >= 4


def test_tfidf_fit_transform_and_unseen_vocab() -> None:
    train_texts = [
        "verify your account password now",
        "quarterly financial report attached",
        "account suspended click here",
        "team lunch meeting tomorrow",
    ]
    test_texts = ["completely unseen vocabulary xyz123"]

    vec = build_tfidf_vectorizer(min_df=1, max_df=1.0)
    X_train = vec.fit_transform(train_texts)
    X_test = vec.transform(test_texts)

    assert issparse(X_train)
    assert issparse(X_test)
    assert X_test.shape[1] == X_train.shape[1]
    assert X_test.nnz == 0


def test_url_intelligence_lexical_only() -> None:
    ip_url = analyze_single_url("http://192.168.1.10:8080/login?user=a%20b")
    assert ip_url["has_ip_host"] == 1.0
    assert ip_url["is_https"] == 0.0
    assert ip_url["has_suspicious_port"] == 1.0
    assert ip_url["percent_encoded_count"] == 1.0

    short_url = analyze_single_url("https://bit.ly/3xYz")
    assert short_url["is_https"] == 1.0
    assert short_url["is_shortener"] == 1.0

    puny_url = analyze_single_url("https://xn--pple-43d.com/signin")
    assert puny_url["has_punycode"] == 1.0

    cred_url = analyze_single_url("http://user:pass@example.com/login")
    assert cred_url["has_userinfo"] == 1.0

    malformed = analyze_single_url("http://[::1:99999/bad")
    assert malformed["url_length"] > 0.0


def test_extract_url_features_multiple_and_empty() -> None:
    assert extract_url_features("")["url_count"] == 0.0

    text = (
        "Check https://example.com/a and https://example.com/a "
        "and http://bit.ly/abc"
    )
    urls = extract_urls_from_text(text)
    assert len(urls) == 2  # deduplicated

    feats = extract_url_features(text)
    assert feats["url_count"] == 2.0
    assert feats["https_url_ratio"] == 0.5
    assert feats["has_url_shortener"] == 1.0


def test_email_features_missing_and_present_fields() -> None:
    minimal = extract_email_features("")
    assert minimal["has_sender"] == 0.0
    assert minimal["subject_length"] == 0.0

    rich = extract_email_features(
        email_text="<html><body>Click https://test.example/login</body></html>",
        subject="URGENT: Verify Account!",
        sender="Security Team <alert@test.example>",
        has_attachment=True,
    )
    assert rich["has_sender"] == 1.0
    assert rich["sender_has_display_name"] == 1.0
    assert rich["sender_formatting_anomaly"] == 0.0
    assert rich["has_html"] == 1.0
    assert rich["has_attachment_metadata"] == 1.0
    assert rich["url_count"] == 1.0


def test_combined_feature_pipeline_sparse_and_deterministic() -> None:
    train_df = pd.DataFrame(
        {
            "email_text": [
                "Verify your account at http://192.168.1.1/login",
                "Weekly team sync notes attached",
                "Urgent password reset required http://bit.ly/reset",
                "Lunch order for Friday",
            ],
            "subject": ["Urgent", "Sync", "Password", "Lunch"],
            "sender": ["a@b.com", "c@d.com", "e@f.com", "g@h.com"],
        }
    )
    test_df = pd.DataFrame(
        {
            "email_text": ["Confirm your password now"],
            "subject": ["Alert"],
            "sender": ["Support <s@x.com>"],
        }
    )

    pipeline = build_feature_pipeline(max_tfidf_features=100, min_df=1, max_df=1.0)
    X_train = pipeline.fit_transform(train_df)
    X_test_1 = pipeline.transform(test_df)
    X_test_2 = pipeline.transform(test_df)

    assert issparse(X_train)
    assert issparse(X_test_1)
    assert X_train.shape[1] == X_test_1.shape[1]
    assert (X_test_1 - X_test_2).nnz == 0
