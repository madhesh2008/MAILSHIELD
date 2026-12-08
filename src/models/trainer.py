"""Model training, comparison, and versioned artifact persistence for MAILSHIELD."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
from typing import Any
import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

from config import MODELS_DIR, RANDOM_SEED
from src.data.preprocessing import preprocess_dataframe, split_dataset
from src.features.email_features import build_feature_pipeline
from src.models.evaluator import evaluate_predictions, select_best_model
from src.utils.validators import ValidationError, validate_dataset


class TrainingError(Exception):
    """Raised when training cannot proceed due to invalid data or configuration."""


def get_model_configs(random_state: int = RANDOM_SEED) -> dict[str, Any]:
    """Return centralized, reproducible classifier configurations."""
    return {
        "logistic_regression": LogisticRegression(
            C=1.0,
            max_iter=1000,
            class_weight="balanced",
            random_state=random_state,
        ),
        "multinomial_nb": MultinomialNB(alpha=1.0),
        "random_forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            n_jobs=1,
            class_weight="balanced",
            random_state=random_state,
        ),
    }


def _dataset_fingerprint(df: pd.DataFrame) -> str:
    """Compute a short SHA-256 fingerprint of dataset shape and labels."""
    payload = f"{len(df)}:{list(df.columns)}:{df['label'].value_counts().to_dict()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def save_model_artifact(
    pipeline: Pipeline,
    model_name: str,
    metadata: dict[str, Any],
    models_dir: Path = MODELS_DIR,
) -> tuple[Path, Path]:
    """Persist a trained pipeline and its metadata JSON without overwriting."""
    models_dir = Path(models_dir)
    models_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base_id = f"mailshield_{model_name}_{timestamp}"
    model_path = models_dir / f"{base_id}.joblib"
    meta_path = models_dir / f"{base_id}.json"

    counter = 1
    while model_path.exists() or meta_path.exists():
        model_path = models_dir / f"{base_id}_{counter}.joblib"
        meta_path = models_dir / f"{base_id}_{counter}.json"
        counter += 1

    joblib.dump(pipeline, model_path)
    meta_payload = {
        "model_id": model_path.stem,
        "artifact_file": model_path.name,
        **metadata,
    }
    meta_path.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")
    return model_path, meta_path


def train_and_compare_models(
    df: pd.DataFrame,
    test_size: float = 0.2,
    random_state: int = RANDOM_SEED,
    min_records: int = 10,
    max_tfidf_features: int = 10000,
    min_df: int | float = 2,
    save_best: bool = False,
    models_dir: Path = MODELS_DIR,
) -> dict[str, Any]:
    """Validate, split, train, and evaluate all configured classifiers."""
    try:
        val_result = validate_dataset(df)
    except ValidationError as exc:
        raise TrainingError(str(exc)) from exc

    clean_df = val_result.valid_df
    for optional_col in ("subject", "sender"):
        if optional_col not in clean_df.columns:
            clean_df[optional_col] = ""
    if len(clean_df) < min_records:
        raise TrainingError(
            f"Insufficient valid records ({len(clean_df)} < {min_records}) for training."
        )

    present_classes = set(clean_df["label"].unique())
    if present_classes != {"phishing", "legitimate"}:
        raise TrainingError(
            f"Both 'phishing' and 'legitimate' classes are required; found {present_classes}."
        )

    processed_df = preprocess_dataframe(clean_df)
    train_df, test_df, split_report = split_dataset(
        processed_df, test_size=test_size, random_state=random_state
    )

    feature_pipeline = build_feature_pipeline(
        max_tfidf_features=max_tfidf_features,
        min_df=min_df,
    )
    X_train = feature_pipeline.fit_transform(train_df)
    y_train = train_df["label"].to_numpy()
    X_test = feature_pipeline.transform(test_df)
    y_test = test_df["label"].to_numpy()

    configs = get_model_configs(random_state=random_state)
    comparison: list[dict[str, Any]] = []
    trained_pipelines: dict[str, Pipeline] = {}

    for model_name, estimator in configs.items():
        t0 = time.perf_counter()
        estimator.fit(X_train, y_train)
        train_dur = time.perf_counter() - t0

        t1 = time.perf_counter()
        y_pred = estimator.predict(X_test)
        y_prob = None
        if hasattr(estimator, "predict_proba"):
            classes = list(estimator.classes_)
            if "phishing" in classes:
                phish_idx = classes.index("phishing")
                y_prob = estimator.predict_proba(X_test)[:, phish_idx]
        pred_dur = time.perf_counter() - t1

        metrics = evaluate_predictions(y_test, y_pred, y_prob=y_prob)
        full_pipeline = Pipeline(
            steps=[("features", feature_pipeline), ("classifier", estimator)]
        )
        trained_pipelines[model_name] = full_pipeline
        comparison.append(
            {
                "model_name": model_name,
                "train_duration_sec": round(train_dur, 4),
                "predict_duration_sec": round(pred_dur, 4),
                "metrics": metrics,
            }
        )

    best_model_name = select_best_model(comparison)
    saved_paths: dict[str, str] | None = None

    if save_best and best_model_name is not None:
        best_row = next(r for r in comparison if r["model_name"] == best_model_name)
        metadata = {
            "model_type": best_model_name,
            "trained_at_utc": datetime.now(timezone.utc).isoformat(),
            "dataset_fingerprint": _dataset_fingerprint(clean_df),
            "record_count": len(clean_df),
            "split_config": split_report,
            "feature_config": {
                "max_tfidf_features": max_tfidf_features,
                "min_df": min_df,
            },
            "metrics": best_row["metrics"],
            "random_state": random_state,
            "scikit_learn_version": sklearn.__version__,
        }
        m_path, j_path = save_model_artifact(
            trained_pipelines[best_model_name],
            best_model_name,
            metadata,
            models_dir=models_dir,
        )
        saved_paths = {"model_path": str(m_path), "metadata_path": str(j_path)}

    return {
        "validation_summary": val_result.summary,
        "split_report": split_report,
        "comparison": comparison,
        "best_model_name": best_model_name,
        "saved_paths": saved_paths,
        "trained_pipelines": trained_pipelines,
    }


if __name__ == "__main__":
    import argparse
    from src.data.loader import load_csv_dataset

    parser = argparse.ArgumentParser(description="Train MAILSHIELD phishing classifiers.")
    parser.add_argument("--data", required=True, help="Path to raw CSV dataset.")
    parser.add_argument("--test-size", type=float, default=0.2, help="Held-out test fraction.")
    args = parser.parse_args()

    raw_df, meta = load_csv_dataset(args.data)
    res = train_and_compare_models(raw_df, test_size=args.test_size, save_best=True)
    print(f"Best model: {res['best_model_name']}")
    print(f"Saved paths: {res['saved_paths']}")
