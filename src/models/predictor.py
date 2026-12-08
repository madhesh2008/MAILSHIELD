"""Trusted model loading and inference engine for MAILSHIELD."""

from pathlib import Path
from typing import Any
import joblib
import pandas as pd
from sklearn.pipeline import Pipeline

from config import MODELS_DIR
from src.data.preprocessing import preprocess_dataframe
from src.features.text_features import count_suspicious_indicators
from src.features.url_features import extract_url_features
from src.utils.validators import ValidationError, validate_file_path


class PredictionError(Exception):
    """Raised when model loading or inference fails."""


def load_trusted_model(
    model_path: Path | str,
    models_dir: Path = MODELS_DIR,
) -> Pipeline:
    """Load a trusted MAILSHIELD joblib pipeline from the models directory."""
    try:
        safe_path = validate_file_path(
            file_path=model_path,
            allowed_extensions=(".joblib",),
            base_dir=models_dir,
        )
    except ValidationError as exc:
        raise PredictionError(f"Invalid model artifact path: {exc}") from exc

    loaded = joblib.load(safe_path)
    if not isinstance(loaded, Pipeline):
        raise PredictionError("Loaded artifact is not a valid Scikit-learn Pipeline.")
    return loaded


def predict_email(
    pipeline: Pipeline,
    email_text: Any,
    subject: Any = "",
    sender: Any = "",
    model_name: str = "mailshield_model",
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Run deterministic phishing classification on a single email record.

    Note: `confidence` is an estimated model score, not a verified probability
    or guarantee that an email is safe.
    """
    if not isinstance(pipeline, Pipeline):
        raise PredictionError("A valid fitted Pipeline is required for prediction.")
    if email_text is None or not isinstance(email_text, str) or not email_text.strip():
        raise PredictionError("Email text must be a non-empty string.")

    record_df = pd.DataFrame(
        [
            {
                "email_text": email_text,
                "subject": "" if subject is None else str(subject),
                "sender": "" if sender is None else str(sender),
            }
        ]
    )
    processed_df = preprocess_dataframe(record_df)
    clean_text = str(processed_df.loc[0, "email_text"])

    confidence: float | None = None
    if hasattr(pipeline, "predict_proba"):
        probs = pipeline.predict_proba(processed_df)[0]
        classes = list(pipeline.classes_)
        if "phishing" in classes:
            phish_prob = float(probs[classes.index("phishing")])
            predicted_label = "phishing" if phish_prob >= threshold else "legitimate"
            confidence = phish_prob if predicted_label == "phishing" else (1.0 - phish_prob)
        else:
            predicted_label = str(pipeline.predict(processed_df)[0])
    else:
        predicted_label = str(pipeline.predict(processed_df)[0])

    prediction = 1 if predicted_label == "phishing" else 0

    return {
        "prediction": prediction,
        "predicted_label": predicted_label,
        "confidence": round(confidence, 4) if confidence is not None else None,
        "model_name": model_name,
        "threshold": threshold,
        "suspicious_indicators": count_suspicious_indicators(clean_text),
        "url_indicators": extract_url_features(clean_text),
        "analysis_status": "success",
    }
