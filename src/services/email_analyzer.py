"""Email analysis orchestration service for MAILSHIELD."""

from email import policy
from email.parser import BytesParser
import json
from pathlib import Path
from typing import Any

from config import ALLOWED_EMAIL_EXTENSIONS, MAX_UPLOAD_SIZE_BYTES, MODELS_DIR
from src.data.preprocessing import preprocess_text
from src.features.email_features import extract_email_features
from src.features.text_features import count_suspicious_indicators
from src.features.url_features import extract_url_features, extract_urls_from_text
from src.models.predictor import PredictionError, load_trusted_model, predict_email
from src.services.history import HistoryService


class EmailAnalysisError(ValueError):
    """Raised when an email analysis request or upload is invalid."""


def find_latest_trusted_model(
    models_dir: Path = MODELS_DIR,
) -> tuple[Path | None, dict[str, Any] | None]:
    """Locate the most recent trusted .joblib model and its metadata JSON."""
    models_path = Path(models_dir)
    if not models_path.exists():
        return None, None

    joblib_files = sorted(
        models_path.glob("mailshield_*.joblib"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not joblib_files:
        return None, None

    latest_model = joblib_files[0]
    meta_path = latest_model.with_suffix(".json")
    metadata: dict[str, Any] | None = None
    if meta_path.exists():
        try:
            metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            metadata = None
    return latest_model, metadata


def parse_uploaded_email_bytes(filename: str, raw_bytes: bytes) -> dict[str, Any]:
    """Safely parse uploaded .txt or .eml bytes without executing attachments."""
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EMAIL_EXTENSIONS:
        raise EmailAnalysisError(
            f"Unsupported file type '{ext}'. Allowed: {ALLOWED_EMAIL_EXTENSIONS}."
        )
    if not raw_bytes:
        raise EmailAnalysisError("Uploaded file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_SIZE_BYTES:
        raise EmailAnalysisError(
            f"Uploaded file exceeds maximum size ({MAX_UPLOAD_SIZE_BYTES} bytes)."
        )

    if ext == ".txt":
        text = raw_bytes.decode("utf-8", errors="replace")
        return {
            "subject": "",
            "sender": "",
            "email_text": text,
            "has_attachment": False,
        }

    # .eml passive MIME parsing
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    subject = str(msg.get("Subject", "") or "")
    sender = str(msg.get("From", "") or "")
    has_attachment = False
    body_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or "").lower()
            if disposition == "attachment":
                has_attachment = True
                continue
            content_type = part.get_content_type()
            if content_type in ("text/plain", "text/html"):
                try:
                    payload = part.get_content()
                    if isinstance(payload, str):
                        body_parts.append(payload)
                except Exception:
                    continue
    else:
        try:
            payload = msg.get_content()
            if isinstance(payload, str):
                body_parts.append(payload)
        except Exception:
            body_parts.append(raw_bytes.decode("utf-8", errors="replace"))

    return {
        "subject": subject,
        "sender": sender,
        "email_text": "\n".join(body_parts).strip(),
        "has_attachment": has_attachment,
    }


def analyze_email(
    email_text: Any,
    subject: Any = "",
    sender: Any = "",
    has_attachment: bool = False,
    models_dir: Path = MODELS_DIR,
    history_service: HistoryService | None = None,
) -> dict[str, Any]:
    """Analyze an email using static indicators and, if available, a trusted ML model."""
    if email_text is None or not isinstance(email_text, str) or not email_text.strip():
        raise EmailAnalysisError("Email body must be a non-empty string.")

    clean_text = preprocess_text(email_text)
    subj_str = "" if subject is None else str(subject)
    sender_str = "" if sender is None else str(sender)

    email_feats = extract_email_features(
        email_text=clean_text,
        subject=subj_str,
        sender=sender_str,
        has_attachment=has_attachment,
    )
    url_feats = extract_url_features(clean_text)
    extracted_urls = extract_urls_from_text(clean_text)
    suspicious_inds = count_suspicious_indicators(clean_text)

    model_path, model_meta = find_latest_trusted_model(models_dir=models_dir)
    if model_path is None:
        result: dict[str, Any] = {
            "analysis_status": "model_unavailable",
            "prediction": None,
            "predicted_label": None,
            "confidence": None,
            "model_name": "none",
            "threshold": None,
            "email_features": email_feats,
            "url_indicators": url_feats,
            "extracted_urls": extracted_urls,
            "suspicious_indicators": suspicious_inds,
            "message": (
                "No trained model artifact found in models/. "
                "Static indicators are shown below; ML classification is unavailable."
            ),
        }
        if history_service is not None:
            history_service.add_record(
                predicted_label=None,
                confidence=None,
                model_name="none",
                subject=subj_str,
                sender=sender_str,
                url_count=int(url_feats["url_count"]),
                suspicious_indicator_total=int(suspicious_inds["suspicious_indicator_total"]),
            )
        return result

    model_name = (
        str(model_meta.get("model_type", model_path.stem))
        if model_meta
        else model_path.stem
    )
    try:
        pipeline = load_trusted_model(model_path, models_dir=models_dir)
        pred_result = predict_email(
            pipeline=pipeline,
            email_text=email_text,
            subject=subj_str,
            sender=sender_str,
            model_name=model_name,
        )
    except PredictionError as exc:
        raise EmailAnalysisError(f"Model inference failed: {exc}") from exc

    if history_service is not None:
        history_service.add_record(
            predicted_label=pred_result["predicted_label"],
            confidence=pred_result["confidence"],
            model_name=pred_result["model_name"],
            subject=subj_str,
            sender=sender_str,
            url_count=int(url_feats["url_count"]),
            suspicious_indicator_total=int(suspicious_inds["suspicious_indicator_total"]),
        )

    return {
        **pred_result,
        "email_features": email_feats,
        "extracted_urls": extracted_urls,
    }
