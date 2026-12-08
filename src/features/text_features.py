"""Text statistics, suspicious language indicators, and TF-IDF utilities."""

import re
import string
from typing import Any
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer

SENTENCE_SPLIT_PATTERN = re.compile(r"[.!?]+")
WORD_PATTERN = re.compile(r"\b\w+\b")
SPECIAL_CHAR_SET = frozenset("!@#$%^&*()_+-=[]{}|;':\",./<>?`~\\")

SUSPICIOUS_INDICATORS: dict[str, tuple[str, ...]] = {
    "urgency": (
        "immediate action required",
        "act now",
        "urgent",
        "within 24 hours",
        "expires today",
        "limited time",
    ),
    "account_suspension": (
        "account suspended",
        "account will be closed",
        "account locked",
        "suspended",
        "deactivated",
    ),
    "password_verification": (
        "confirm your password",
        "reset your password",
        "password expired",
        "update your password",
    ),
    "payment_requests": (
        "payment overdue",
        "wire transfer",
        "invoice attached",
        "billing problem",
        "update payment",
    ),
    "financial_rewards": (
        "claim your reward",
        "you have won",
        "prize",
        "lottery",
        "inheritance",
    ),
    "credential_requests": (
        "verify your account",
        "confirm your identity",
        "login credentials",
        "ssn",
        "social security",
    ),
    "security_alerts": (
        "unusual sign-in",
        "security alert",
        "unauthorized access",
        "suspicious activity",
    ),
    "impersonation": (
        "security team",
        "customer support",
        "helpdesk",
        "irs",
        "paypal",
    ),
    "threatening": (
        "legal action",
        "terminated",
        "permanently disabled",
        "failure to comply",
    ),
}


def extract_text_statistics(text: Any) -> dict[str, float]:
    """Extract deterministic lexical and character-level statistics from text."""
    if text is None or not isinstance(text, str) or not text:
        return {
            "char_count": 0.0,
            "word_count": 0.0,
            "sentence_count": 0.0,
            "avg_word_length": 0.0,
            "uppercase_ratio": 0.0,
            "digit_ratio": 0.0,
            "punctuation_ratio": 0.0,
            "special_char_count": 0.0,
            "exclamation_count": 0.0,
            "question_count": 0.0,
        }

    char_count = float(len(text))
    words = WORD_PATTERN.findall(text)
    word_count = float(len(words))
    sentences = [s for s in SENTENCE_SPLIT_PATTERN.split(text) if s.strip()]
    sentence_count = float(len(sentences))
    avg_word_length = (
        float(sum(len(w) for w in words) / word_count) if word_count > 0 else 0.0
    )

    uppercase_count = sum(1 for c in text if c.isupper())
    digit_count = sum(1 for c in text if c.isdigit())
    punct_count = sum(1 for c in text if c in string.punctuation)
    special_count = sum(1 for c in text if c in SPECIAL_CHAR_SET)

    return {
        "char_count": char_count,
        "word_count": word_count,
        "sentence_count": sentence_count,
        "avg_word_length": avg_word_length,
        "uppercase_ratio": uppercase_count / char_count,
        "digit_ratio": digit_count / char_count,
        "punctuation_ratio": punct_count / char_count,
        "special_char_count": float(special_count),
        "exclamation_count": float(text.count("!")),
        "question_count": float(text.count("?")),
    }


def count_suspicious_indicators(
    text: Any,
    indicators: dict[str, tuple[str, ...]] = SUSPICIOUS_INDICATORS,
) -> dict[str, int]:
    """Count heuristic phishing language indicators by category."""
    counts: dict[str, int] = {f"ind_{cat}": 0 for cat in indicators}
    counts["suspicious_indicator_total"] = 0

    if not text or not isinstance(text, str):
        return counts

    lowered = text.lower()
    total = 0
    for category, phrases in indicators.items():
        cat_count = sum(1 for phrase in phrases if phrase in lowered)
        counts[f"ind_{category}"] = cat_count
        total += cat_count

    counts["suspicious_indicator_total"] = total
    return counts


def build_tfidf_vectorizer(
    ngram_range: tuple[int, int] = (1, 2),
    max_features: int = 10000,
    stop_words: str | None = "english",
    min_df: int | float = 2,
    max_df: int | float = 0.95,
) -> TfidfVectorizer:
    """Create a configurable TfidfVectorizer (must be fitted on training data only)."""
    return TfidfVectorizer(
        ngram_range=ngram_range,
        max_features=max_features,
        stop_words=stop_words,
        min_df=min_df,
        max_df=max_df,
        sublinear_tf=True,
    )


class TextStatsTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer extracting numeric text statistics as a sparse matrix."""

    def fit(self, X: Any, y: Any = None) -> "TextStatsTransformer":
        return self

    def transform(self, X: Any) -> csr_matrix:
        rows: list[list[float]] = []
        for item in X:
            stats = extract_text_statistics(item)
            inds = count_suspicious_indicators(item)
            row = list(stats.values()) + [float(inds["suspicious_indicator_total"])]
            rows.append(row)
        return csr_matrix(np.asarray(rows, dtype=np.float64))
