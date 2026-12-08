# MAILSHIELD — Intelligent Phishing Email Detection System

**College Project Report**

- **Author**: `[Author Name Placeholder]`
- **Institution**: `[Institution Name Placeholder]`
- **Supervisor**: `[Supervisor Name Placeholder]`
- **Submission Date**: `[Submission Date Placeholder]`

---

## 1. Abstract
MAILSHIELD is a locally executable, machine-learning-powered phishing email detection system built with Python, Scikit-learn, Pandas, NumPy, and Streamlit. It combines TF-IDF text vectorization with static lexical URL and email metadata features to classify emails into `phishing` or `legitimate` while maintaining strict security boundaries (no attachment execution, no URL fetching, and privacy-preserving local history).

## 2. Introduction & Problem Statement
Phishing emails remain one of the primary vectors for credential theft and social engineering. Traditional rule-based filters struggle against evolving phrasing, while cloud-based scanners raise privacy concerns for sensitive correspondence. MAILSHIELD addresses this by providing a transparent, offline-capable diagnostic workstation.

## 3. Objectives
1. Ingest, validate, and deduplicate labeled phishing and legitimate email datasets.
2. Extract static text, URL, and email metadata features without network requests.
3. Train and compare Scikit-learn classifiers (Logistic Regression, Multinomial Naive Bayes, Random Forest) using leakage-free stratified splits.
4. Present held-out evaluation metrics, confusion matrix, and an interactive Streamlit instrument-cluster UI.

## 4. Existing vs. Proposed System
- **Existing**: Manual inspection or opaque cloud filters.
- **Proposed**: Modular local pipeline separating ML classification from static heuristic indicators, featuring a categorical Threat Tachometer (`CLEAR`, `CAUTION`, `DANGER`, `UNAVAILABLE`).

## 5. Requirements & Technologies Used
- **Language**: Python 3.15.2
- **ML & NLP**: Scikit-learn 1.9.1, Pandas 3.1.2, NumPy 2.5.5, SciPy 1.18.1, NLTK 3.10.4, Joblib 1.6.0
- **UI & Visualization**: Streamlit 1.68.0, Matplotlib 3.11.2, Seaborn 0.13.2
- **Testing**: Pytest 9.2.0

## 6. System Architecture & Module Descriptions
- `src/data/loader.py`: CSV ingestion with encoding fallback and schema normalization.
- `src/utils/validators.py`: Path-traversal protection, size/extension checks, and auditable row validation.
- `src/data/preprocessing.py`: NFKC Unicode normalization, safe HTML stripping (`HTMLParser`), normalized-content hashing, and stratified splitting.
- `src/features/`: `text_features.py` (TF-IDF + text stats + 9-category indicators), `url_features.py` (static lexical URL parsing), `email_features.py` (header/subject/body features + `ColumnTransformer`).
- `src/models/`: `trainer.py`, `evaluator.py`, `predictor.py`.
- `src/services/`: `email_analyzer.py`, `history.py`.
- `pages/`: `dashboard.py`, `email_analyzer.py`, `model_performance.py`, `dataset_insights.py`, `analysis_history.py`.

## 7. Dataset Collection & Preprocessing
- **Source**: `data/raw/Phishing_Email.csv` (18,650 raw rows: 11,322 legitimate, 7,328 phishing).
- **Validation & Deduplication**: 1,115 invalid/duplicate rows rejected by `validate_dataset`, plus 22 normalized-content duplicates removed by `deduplicate_near_duplicates`, yielding **17,513** clean records (10,976 legitimate, 6,537 phishing).
- **Split**: 80/20 stratified split (`random_state=42`): 14,010 training / 3,503 held-out test.

## 8. Model Evaluation & Results (Held-Out Test Set, n = 3,503)
| Model | Accuracy | Phishing Precision | Phishing Recall | Phishing F1 | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| **Random Forest** *(Selected)* | **0.9252** | **0.8432** | **0.9824** | **0.9075** | **0.9919** |
| Logistic Regression | 0.8236 | 0.7598 | 0.7714 | 0.7656 | 0.8651 |
| Multinomial Naive Bayes | 0.6215 | 0.4960 | 0.8631 | 0.6300 | 0.7346 |

- **Random Forest Confusion Matrix**: `TN=1956, FP=239, FN=23, TP=1285` (False-Negative Rate: `0.0176`, PR-AUC: `0.9875`).

## 9. Security Considerations
- Passive `.txt`/`.eml` parsing (5 MB limit); attachments are never executed.
- Static-only URL lexical parsing; zero DNS/HTTP requests.
- Untrusted email HTML is never rendered with `unsafe_allow_html=True`.
- `HistoryService` stores truncated subject previews and sender domains rather than full email bodies.

## 10. Limitations & Future Scope
- Random Forest probabilities are uncalibrated; scores are not guarantees of safety.
- Stratified random splitting does not eliminate all near-template campaign leakage without sender/campaign group IDs.
- Future work: probability calibration (e.g., isotonic/Platt scaling) and group-aware splitting when campaign metadata is available.

## 11. Conclusion
MAILSHIELD delivers a verified, reproducible, and security-conscious phishing email detection system suitable for local academic and internship demonstration.
