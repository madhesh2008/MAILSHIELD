# MAILSHIELD Architecture

## 1. System Overview

MAILSHIELD is structured as a modular Python application separating data ingestion, feature engineering, machine learning, application services, and the Streamlit presentation layer.

## 2. Architectural Decisions

1. **Flat Project Root**: `app.py` and `config.py` sit at the repository root (`MAILSHIELD/`) so `streamlit run app.py` and `pytest` resolve `src.*` imports cleanly without `PYTHONPATH` hacks.
2. **Leakage-Free ML Pipeline**: Data is split using stratified train/test splitting *before* fitting TF-IDF vectorizers or scalers. Preprocessing and feature union are encapsulated in a Scikit-learn `Pipeline` / `ColumnTransformer` so training and inference share identical transformations.
3. **Static-Only Feature Extraction**: URL and email features are extracted strictly via static lexical parsing (`urllib.parse`, regex, `email` stdlib). No network requests are ever made to inspected URLs.
4. **Model Selection**:
   - **Logistic Regression**: Primary interpretable baseline with calibrated probabilities.
   - **Multinomial Naive Bayes**: Fast probabilistic text baseline.
   - **Random Forest**: Non-linear ensemble comparison.
5. **UI Theme**: Configured via `.streamlit/config.toml` using Midnight Navy (`#0B1120`), Graphite (`#111827`), Electric Blue (`#2563EB`), and clean white typography (`#F8FAFC`).

## 3. Module Responsibilities

- `src/data/`: Dataset loading (`loader.py`) and text/email normalization (`preprocessing.py`).
- `src/features/`: TF-IDF/NLP features (`text_features.py`), static URL lexical features (`url_features.py`), and header/keyword features (`email_features.py`).
  - **Combined Feature Pipeline**: `build_feature_pipeline()` in `src/features/email_features.py` uses `ColumnTransformer` (`sparse_threshold=1.0`) to combine sparse TF-IDF (`ngram_range=(1, 2)`, `sublinear_tf=True`, fitted on training data only) with sparse numeric matrices from `TextStatsTransformer`, `URLFeaturesTransformer`, and `EmailFeaturesTransformer`.
- `src/models/`: Training & cross-validation (`trainer.py`), inference (`predictor.py`), and metrics/confusion matrix (`evaluator.py`).
- `src/services/`: End-to-end email analysis (`email_analyzer.py`) and local history (`history.py`).
- `src/utils/`: File type, size, and input sanitization (`validators.py`).
- `pages/`: Streamlit UI views (`dashboard.py`, `email_analyzer.py`, `model_performance.py`, `dataset_insights.py`, `analysis_history.py`).
