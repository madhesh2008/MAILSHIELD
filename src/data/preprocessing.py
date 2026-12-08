"""Text preprocessing, stratified splitting, and dataset insights for MAILSHIELD.

All transformations in this module are stateless and deterministic. No learned
transformations (e.g., TF-IDF, scalers) are fitted here.
"""

from html.parser import HTMLParser
import hashlib
import html
import re
import unicodedata
from typing import Any
import pandas as pd
from sklearn.model_selection import train_test_split

from config import RANDOM_SEED

URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
WHITESPACE_PATTERN = re.compile(r"\s+")


class _SafeHTMLTextExtractor(HTMLParser):
    """Extract visible text and anchor hrefs from HTML without executing scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style"):
            self._skip_depth += 1
            return
        if tag_lower == "a":
            for attr_name, attr_val in attrs:
                if attr_name.lower() == "href" and attr_val:
                    self._parts.append(f" {attr_val} ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._parts.append(data)

    def get_text(self) -> str:
        return " ".join(self._parts)


def extract_urls(text: str) -> list[str]:
    """Extract URLs from text using static regex matching (never fetches URLs)."""
    if not text:
        return []
    return URL_PATTERN.findall(text)


def normalize_unicode(text: str) -> str:
    """Normalize Unicode characters using NFKC."""
    return unicodedata.normalize("NFKC", text)


def strip_html_safely(text: str) -> str:
    """Strip HTML tags safely while preserving visible text and link URLs."""
    if "<" not in text and "&" not in text:
        return text
    parser = _SafeHTMLTextExtractor()
    parser.feed(text)
    parser.close()
    extracted = parser.get_text()
    return html.unescape(extracted)


def normalize_whitespace(text: str) -> str:
    """Collapse consecutive whitespace characters into single spaces."""
    return WHITESPACE_PATTERN.sub(" ", text).strip()


def compute_normalized_hash(text: Any) -> str:
    """Compute a deterministic SHA-256 hash of lowercased, whitespace-normalized text."""
    cleaned = preprocess_text(text).lower()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def deduplicate_near_duplicates(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Remove records with identical normalized-content hashes."""
    if df.empty or "email_text" not in df.columns:
        return df.copy(), 0
    hashes = df["email_text"].apply(compute_normalized_hash)
    dup_mask = hashes.duplicated(keep="first")
    removed_count = int(dup_mask.sum())
    deduped = df.loc[~dup_mask].reset_index(drop=True)
    return deduped, removed_count


def preprocess_text(text: Any) -> str:
    """Clean and normalize email text while preserving URLs and security cues."""
    if text is None or (isinstance(text, float) and pd.isna(text)):
        return ""
    raw = str(text)
    if not raw.strip():
        return ""

    normalized = normalize_unicode(raw)
    cleaned = strip_html_safely(normalized)
    return normalize_whitespace(cleaned)


def preprocess_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Apply stateless text preprocessing to `email_text` and `subject` columns."""
    result = df.copy()
    if "email_text" in result.columns:
        result["email_text"] = result["email_text"].apply(preprocess_text)
    if "subject" in result.columns:
        result["subject"] = result["subject"].apply(preprocess_text)
    return result


def split_dataset(
    df: pd.DataFrame,
    test_size: float = 0.2,
    random_state: int = RANDOM_SEED,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Perform stratified train/test split and check for exact-content leakage.

    Note: A stratified random split does not eliminate grouping leakage if
    near-duplicate or templated emails from the same campaign appear across splits.
    """
    if df.empty:
        raise ValueError("Cannot split an empty DataFrame.")
    if "label" not in df.columns:
        raise ValueError("DataFrame must contain 'label' column for stratification.")
    if not 0.0 < test_size < 1.0:
        raise ValueError("test_size must be strictly between 0.0 and 1.0.")

    train_df, test_df = train_test_split(
        df,
        test_size=test_size,
        random_state=random_state,
        stratify=df["label"],
    )

    train_df = train_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    train_texts = set(train_df["email_text"]) if "email_text" in train_df.columns else set()
    test_texts = set(test_df["email_text"]) if "email_text" in test_df.columns else set()
    exact_overlap = len(train_texts & test_texts)

    report: dict[str, Any] = {
        "train_size": len(train_df),
        "test_size": len(test_df),
        "train_distribution": train_df["label"].value_counts().to_dict(),
        "test_distribution": test_df["label"].value_counts().to_dict(),
        "exact_content_overlap": exact_overlap,
        "random_state": random_state,
    }

    return train_df, test_df, report


def compute_dataset_insights(df: pd.DataFrame) -> dict[str, Any]:
    """Compute structured dataset statistics for reporting and dashboard views."""
    total_emails = len(df)
    if total_emails == 0:
        return {
            "total_emails": 0,
            "phishing_count": 0,
            "legitimate_count": 0,
            "class_imbalance_ratio": 0.0,
            "missing_values": {},
            "duplicate_count": 0,
            "source_distribution": {},
        }

    label_counts = df["label"].value_counts().to_dict() if "label" in df.columns else {}
    phishing_count = int(label_counts.get("phishing", 0))
    legitimate_count = int(label_counts.get("legitimate", 0))

    minority = min(phishing_count, legitimate_count)
    majority = max(phishing_count, legitimate_count)
    imbalance_ratio = round(majority / minority, 4) if minority > 0 else 0.0

    missing_values = {col: int(df[col].isna().sum()) for col in df.columns}
    duplicate_count = (
        int(df.duplicated(subset=["email_text"]).sum())
        if "email_text" in df.columns
        else 0
    )
    source_distribution = (
        df["source_dataset"].value_counts().to_dict()
        if "source_dataset" in df.columns
        else {}
    )

    return {
        "total_emails": total_emails,
        "phishing_count": phishing_count,
        "legitimate_count": legitimate_count,
        "class_imbalance_ratio": imbalance_ratio,
        "missing_values": missing_values,
        "duplicate_count": duplicate_count,
        "source_distribution": source_distribution,
    }
