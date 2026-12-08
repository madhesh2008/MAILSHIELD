# MAILSHIELD Development Plan

## Phase 0: Architecture Finalization & Project Foundation (Current)
- Inspect environment and verify Python/dependency compatibility.
- Finalize directory structure, configuration, and documentation.
- Set up `.venv`, install pinned dependencies, and verify foundation.

## Phase 1: Data Ingestion, Validation & Preprocessing
- Implement `src/utils/validators.py` (file type/size, input sanitization).
- Implement `src/data/loader.py` and `src/data/preprocessing.py`.
- Add unit tests in `tests/test_validators.py` and `tests/test_preprocessing.py`.

## Phase 2: Feature Engineering
- Implement `src/features/url_features.py` (static lexical URL features).
- Implement `src/features/email_features.py` (subject, sender, phishing keywords).
- Implement `src/features/text_features.py` (TF-IDF / NLP pipeline components).
- Add unit tests in `tests/test_features.py`.

## Phase 3: ML Training, Evaluation & Inference
- Implement `src/models/trainer.py`, `evaluator.py`, and `predictor.py`.
- Train and evaluate Logistic Regression, Multinomial Naive Bayes, and Random Forest on real phishing/legitimate datasets with stratified splits.

## Phase 4: Application Services & Premium UI
- Implement `src/services/email_analyzer.py` and `history.py`.
- Build Streamlit pages (`dashboard.py`, `email_analyzer.py`, `model_performance.py`, `dataset_insights.py`, `analysis_history.py`) with the Midnight Navy / Electric Blue design system.

## Phase 5: Integration Testing & Final Polish
- End-to-end verification, UI/UX polish, and documentation review.
