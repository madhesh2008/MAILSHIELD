"""Static lexical URL intelligence for MAILSHIELD.

All URL analysis is strictly passive and lexical. No DNS resolution, HTTP/HTTPS
requests, redirects, or script execution are ever performed.
"""

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin

URL_REGEX = re.compile(r"(?:https?://|www\.)[^\s<>\"'\]\)]+", re.IGNORECASE)
PERCENT_ENCODING_REGEX = re.compile(r"%[0-9a-fA-F]{2}")
SUSPICIOUS_URL_CHARS = frozenset("@-_~=")

DEFAULT_URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
    }
)

COMMON_STANDARD_PORTS: frozenset[int] = frozenset({80, 443})


def extract_urls_from_text(text: Any) -> list[str]:
    """Extract and deduplicate URLs from text while preserving order."""
    if not text or not isinstance(text, str):
        return []
    raw_urls = URL_REGEX.findall(text)
    seen: set[str] = set()
    unique_urls: list[str] = []
    for url in raw_urls:
        cleaned = url.rstrip(".,;:!?")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique_urls.append(cleaned)
    return unique_urls


def _is_ip_host(hostname: str) -> bool:
    """Return True if hostname is a literal IPv4 or IPv6 address."""
    if not hostname:
        return False
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def analyze_single_url(
    url: str,
    shorteners: frozenset[str] = DEFAULT_URL_SHORTENERS,
) -> dict[str, float]:
    """Analyze a single URL using static lexical parsing only."""
    normalized = url if url.lower().startswith(("http://", "https://")) else f"http://{url}"
    try:
        parsed = urlparse(normalized)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        # Malformed URL (e.g., invalid port or IPv6 bracket)
        return {
            "url_length": float(len(url)),
            "domain_length": 0.0,
            "subdomain_count": 0.0,
            "has_ip_host": 0.0,
            "is_https": 1.0 if url.lower().startswith("https://") else 0.0,
            "has_suspicious_port": 1.0,
            "excessive_subdomains": 0.0,
            "is_shortener": 0.0,
            "percent_encoded_count": float(len(PERCENT_ENCODING_REGEX.findall(url))),
            "suspicious_char_count": float(sum(1 for c in url if c in SUSPICIOUS_URL_CHARS)),
            "has_punycode": 1.0 if "xn--" in url.lower() else 0.0,
            "has_userinfo": 1.0 if "@" in url else 0.0,
            "path_to_domain_ratio": 0.0,
        }

    domain_parts = [p for p in hostname.split(".") if p]
    subdomain_count = float(max(0, len(domain_parts) - 2)) if not _is_ip_host(hostname) else 0.0
    domain_length = float(len(hostname))
    path_length = float(len(parsed.path or ""))

    return {
        "url_length": float(len(url)),
        "domain_length": domain_length,
        "subdomain_count": subdomain_count,
        "has_ip_host": 1.0 if _is_ip_host(hostname) else 0.0,
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_suspicious_port": 1.0 if (port is not None and port not in COMMON_STANDARD_PORTS) else 0.0,
        "excessive_subdomains": 1.0 if subdomain_count >= 3 else 0.0,
        "is_shortener": 1.0 if hostname in shorteners else 0.0,
        "percent_encoded_count": float(len(PERCENT_ENCODING_REGEX.findall(url))),
        "suspicious_char_count": float(sum(1 for c in url if c in SUSPICIOUS_URL_CHARS)),
        "has_punycode": 1.0 if "xn--" in hostname else 0.0,
        "has_userinfo": 1.0 if (parsed.username is not None or parsed.password is not None) else 0.0,
        "path_to_domain_ratio": (path_length / domain_length) if domain_length > 0 else 0.0,
    }


def extract_url_features(text: Any) -> dict[str, float]:
    """Extract aggregated static URL features from an email body."""
    urls = extract_urls_from_text(text)
    if not urls:
        return {
            "url_count": 0.0,
            "max_url_length": 0.0,
            "avg_url_length": 0.0,
            "max_domain_length": 0.0,
            "max_subdomain_count": 0.0,
            "has_ip_url": 0.0,
            "https_url_ratio": 0.0,
            "has_suspicious_port": 0.0,
            "has_excessive_subdomains": 0.0,
            "has_url_shortener": 0.0,
            "total_percent_encoded": 0.0,
            "total_suspicious_chars": 0.0,
            "has_punycode_url": 0.0,
            "has_userinfo_url": 0.0,
            "max_path_to_domain_ratio": 0.0,
        }

    analyses = [analyze_single_url(u) for u in urls]
    count = float(len(analyses))

    return {
        "url_count": count,
        "max_url_length": max(a["url_length"] for a in analyses),
        "avg_url_length": sum(a["url_length"] for a in analyses) / count,
        "max_domain_length": max(a["domain_length"] for a in analyses),
        "max_subdomain_count": max(a["subdomain_count"] for a in analyses),
        "has_ip_url": 1.0 if any(a["has_ip_host"] > 0 for a in analyses) else 0.0,
        "https_url_ratio": sum(a["is_https"] for a in analyses) / count,
        "has_suspicious_port": 1.0 if any(a["has_suspicious_port"] > 0 for a in analyses) else 0.0,
        "has_excessive_subdomains": 1.0 if any(a["excessive_subdomains"] > 0 for a in analyses) else 0.0,
        "has_url_shortener": 1.0 if any(a["is_shortener"] > 0 for a in analyses) else 0.0,
        "total_percent_encoded": sum(a["percent_encoded_count"] for a in analyses),
        "total_suspicious_chars": sum(a["suspicious_char_count"] for a in analyses),
        "has_punycode_url": 1.0 if any(a["has_punycode"] > 0 for a in analyses) else 0.0,
        "has_userinfo_url": 1.0 if any(a["has_userinfo"] > 0 for a in analyses) else 0.0,
        "max_path_to_domain_ratio": max(a["path_to_domain_ratio"] for a in analyses),
    }


class URLFeaturesTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer extracting static URL features as a sparse matrix."""

    def fit(self, X: Any, y: Any = None) -> "URLFeaturesTransformer":
        return self

    def transform(self, X: Any) -> csr_matrix:
        rows = [list(extract_url_features(item).values()) for item in X]
        return csr_matrix(np.asarray(rows, dtype=np.float64))
