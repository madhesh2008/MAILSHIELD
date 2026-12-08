"""Email-level intelligence and combined feature pipeline for MAILSHIELD.

Extracts subject, sender, and structural metadata features using lexical
analysis only. Does not claim to verify sender authenticity or SPF/DKIM/DMARC.
"""

import re
import string
from typing import Any
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer

from src.features.text_features import (
    TextStatsTransformer,
    build_tfidf_vectorizer,
    count_suspicious_indicators,
)
from src.features.url_features import URLFeaturesTransformer, extract_urls_from_text

EMAIL_ADDRESS_REGEX = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")
HTML_TAG_REGEX = re.compile(r"<(?:html|body|div|p|a|table|span|br)\b", re.IGNORECASE)


def _safe_str(val: Any) -> str:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return ""
    return str(val)


def extract_email_features(
    email_text: Any,
    subject: Any = "",
    sender: Any = "",
    has_attachment: bool = False,
) -> dict[str, float]:
    """Extract structured email metadata and lexical features."""
    body_str = _safe_str(email_text)
    subj_str = _safe_str(subject)
    sender_str = _safe_str(sender).strip()

    subj_len = float(len(subj_str))
    subj_words = subj_str.split()
    subj_word_count = float(len(subj_words))
    subj_upper = sum(1 for c in subj_str if c.isupper())
    subj_punct = sum(1 for c in subj_str if c in string.punctuation)

    has_sender = 1.0 if sender_str else 0.0
    email_match = EMAIL_ADDRESS_REGEX.search(sender_str)
    sender_domain = email_match.group(1) if email_match else ""
    sender_domain_length = float(len(sender_domain))
    sender_has_display_name = 1.0 if ("<" in sender_str and ">" in sender_str) else 0.0
    sender_formatting_anomaly = (
        1.0 if (sender_str and email_match is None) else 0.0
    )

    body_len = float(len(body_str))
    body_to_subject_ratio = (body_len / subj_len) if subj_len > 0 else body_len

    has_html = 1.0 if HTML_TAG_REGEX.search(body_str) else 0.0
    url_count = float(len(extract_urls_from_text(body_str)))
    ind_count = float(count_suspicious_indicators(body_str)["suspicious_indicator_total"])

    return {
        "subject_length": subj_len,
        "subject_word_count": subj_word_count,
        "subject_uppercase_ratio": (subj_upper / subj_len) if subj_len > 0 else 0.0,
        "subject_punctuation_ratio": (subj_punct / subj_len) if subj_len > 0 else 0.0,
        "has_sender": has_sender,
        "sender_domain_length": sender_domain_length,
        "sender_has_display_name": sender_has_display_name,
        "sender_formatting_anomaly": sender_formatting_anomaly,
        "body_to_subject_ratio": body_to_subject_ratio,
        "has_html": has_html,
        "has_attachment_metadata": 1.0 if has_attachment else 0.0,
        "url_count": url_count,
        "suspicious_indicator_count": ind_count,
    }


class EmailFeaturesTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer extracting email metadata features as a sparse matrix."""

    def fit(self, X: Any, y: Any = None) -> "EmailFeaturesTransformer":
        return self

    def transform(self, X: pd.DataFrame) -> csr_matrix:
        if not isinstance(X, pd.DataFrame):
            raise TypeError("EmailFeaturesTransformer expects a pandas DataFrame.")

        rows: list[list[float]] = []
        has_subj = "subject" in X.columns
        has_sender = "sender" in X.columns

        for idx in range(len(X)):
            row = X.iloc[idx]
            feats = extract_email_features(
                email_text=row["email_text"] if "email_text" in X.columns else "",
                subject=row["subject"] if has_subj else "",
                sender=row["sender"] if has_sender else "",
            )
            rows.append(list(feats.values()))

        return csr_matrix(np.asarray(rows, dtype=np.float64))


def build_feature_pipeline(
    max_tfidf_features: int = 10000,
    ngram_range: tuple[int, int] = (1, 2),
    min_df: int | float = 2,
    max_df: int | float = 0.95,
) -> ColumnTransformer:
    """Build the combined sparse feature pipeline (must be fitted on training data only)."""
    tfidf = build_tfidf_vectorizer(
        ngram_range=ngram_range,
        max_features=max_tfidf_features,
        min_df=min_df,
        max_df=max_df,
    )
    return ColumnTransformer(
        transformers=[
            ("tfidf", tfidf, "email_text"),
            ("text_stats", TextStatsTransformer(), "email_text"),
            ("url_features", URLFeaturesTransformer(), "email_text"),
            ("email_features", EmailFeaturesTransformer(), ["email_text", "subject", "sender"]),
        ],
        sparse_threshold=1.0,
    )
