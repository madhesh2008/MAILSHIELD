"""Unit tests for model training, evaluation, persistence, and inference.

Note: These tests use small controlled test-only fixtures to verify pipeline
behavior and do not represent real-world model performance.
"""

from pathlib import Path
import pandas as pd
import pytest

from src.models.evaluator import evaluate_predictions, select_best_model
from src.models.predictor import PredictionError, load_trusted_model, predict_email
from src.models.trainer import TrainingError, train_and_compare_models


def _make_test_fixture_df() -> pd.DataFrame:
    phishing_samples = [
        f"URGENT: Verify your account now at http://192.168.1.{i}/login"
        for i in range(1, 11)
    ]
    legit_samples = [
        f"Hi team, please review the quarterly project notes #{i}."
        for i in range(1, 11)
    ]
    return pd.DataFrame(
        {
            "email_text": phishing_samples + legit_samples,
            "subject": ["Urgent Action"] * 10 + ["Project Notes"] * 10,
            "sender": ["alert@bad.example"] * 10 + ["team@company.example"] * 10,
            "label": ["phishing"] * 10 + ["legitimate"] * 10,
            "source_dataset": ["test_fixture"] * 20,
        }
    )


def test_training_and_artifact_persistence(tmp_path: Path) -> None:
    df = _make_test_fixture_df()
    result = train_and_compare_models(
        df,
        test_size=0.2,
        random_state=42,
        min_records=10,
        max_tfidf_features=200,
        min_df=1,
        save_best=True,
        models_dir=tmp_path,
    )
    assert len(result["comparison"]) == 3
    assert result["best_model_name"] in {"logistic_regression", "multinomial_nb", "random_forest"}
    assert result["saved_paths"] is not None

    model_path = Path(result["saved_paths"]["model_path"])
    meta_path = Path(result["saved_paths"]["metadata_path"])
    assert model_path.exists()
    assert meta_path.exists()

    reloaded = load_trusted_model(model_path, models_dir=tmp_path)
    out1 = predict_email(
        reloaded,
        email_text="URGENT: Verify your account at http://192.168.1.99/login",
        subject="Action Required",
        sender="alert@bad.example",
    )
    out2 = predict_email(
        reloaded,
        email_text="URGENT: Verify your account at http://192.168.1.99/login",
        subject="Action Required",
        sender="alert@bad.example",
    )
    assert out1 == out2
    assert out1["predicted_label"] in {"phishing", "legitimate"}
    assert out1["analysis_status"] == "success"
    assert "suspicious_indicators" in out1
    assert "url_indicators" in out1


def test_training_validation_errors() -> None:
    df_single_class = pd.DataFrame(
        {"email_text": [f"msg {i}" for i in range(12)], "label": ["phishing"] * 12}
    )
    with pytest.raises(TrainingError, match="Both 'phishing' and 'legitimate'"):
        train_and_compare_models(df_single_class, min_records=10)

    df_small = pd.DataFrame(
        {"email_text": ["a", "b"], "label": ["phishing", "legitimate"]}
    )
    with pytest.raises(TrainingError, match="Insufficient valid records"):
        train_and_compare_models(df_small, min_records=10)


def test_evaluator_metrics_and_undefined_handling() -> None:
    metrics = evaluate_predictions(
        y_true=["phishing", "phishing", "legitimate", "legitimate"],
        y_pred=["phishing", "legitimate", "legitimate", "legitimate"],
        y_prob=[0.9, 0.4, 0.1, 0.2],
    )
    assert metrics["accuracy"] == 0.75
    assert metrics["confusion_matrix"]["tp"] == 1
    assert metrics["confusion_matrix"]["fn"] == 1
    assert metrics["false_negative_rate"] == 0.5
    assert metrics["roc_auc"] is not None

    # Undefined precision/recall when no positive predictions
    zero_metrics = evaluate_predictions(
        y_true=["phishing", "legitimate"],
        y_pred=["legitimate", "legitimate"],
    )
    assert zero_metrics["precision"] == 0.0
    assert zero_metrics["roc_auc"] is None
    assert select_best_model([{"model_name": "m1", "metrics": metrics}]) == "m1"


def test_predictor_security_and_invalid_inputs(tmp_path: Path) -> None:
    outside_file = tmp_path.parent / "evil.joblib"
    with pytest.raises(PredictionError, match="Invalid model artifact path"):
        load_trusted_model(outside_file, models_dir=tmp_path)

    df = _make_test_fixture_df()
    res = train_and_compare_models(df, min_records=10, min_df=1, save_best=False)
    pipeline = res["trained_pipelines"]["logistic_regression"]

    with pytest.raises(PredictionError, match="non-empty string"):
        predict_email(pipeline, email_text="")

    # Missing optional fields handled safely
    out = predict_email(pipeline, email_text="Hello team, meeting at 2pm.", subject=None, sender=None)
    assert out["analysis_status"] == "success"
