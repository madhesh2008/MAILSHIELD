# MAILSHIELD

**Detect. Analyze. Protect.**

MAILSHIELD is a locally executable, machine-learning-powered **Intelligent Phishing Email Detection System** built for the Thiranex internship assignment.

## Key Capabilities (Planned)

- **Email & Header Analysis**: Subject, sender, and body text inspection.
- **URL & Keyword Feature Extraction**: Static lexical URL analysis and phishing keyword detection without fetching external links.
- **ML Classification**: Scikit-learn pipeline combining TF-IDF text features and structured email/URL features (Logistic Regression, Multinomial Naive Bayes, Random Forest).
- **Model Evaluation**: Stratified train/test split, cross-validation, accuracy, precision, recall, F1-score, and confusion matrix.
- **File Uploads**: Safe parsing of `.txt` and `.eml` files with strict size and type validation.
- **Dataset Insights & History**: Exploratory dataset analytics and local analysis history.

## Project Structure

```text
MAILSHIELD/
├── app.py                  # Streamlit application entry point
├── config.py               # Centralized configuration and security constants
├── requirements.txt        # Pinned Python dependencies
├── .env.example            # Environment variable template
├── .streamlit/config.toml  # Midnight Navy & Electric Blue UI theme
├── data/
│   ├── raw/                # Immutable raw datasets (gitignored)
│   └── processed/          # Cleaned/split datasets (gitignored)
├── models/                 # Serialized trained models & metrics
├── src/
│   ├── data/               # Dataset loading and preprocessing
│   ├── features/           # Text, URL, and email feature extractors
│   ├── models/             # Training, prediction, and evaluation
│   ├── services/           # Orchestration and analysis history
│   └── utils/              # Input validation and security helpers
├── pages/                  # Streamlit multi-page UI modules
├── tests/                  # Unit tests (pytest)
└── docs/                   # Architecture, security, and roadmap docs
```

## Setup (Local)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
.\.venv\Scripts\streamlit.exe run app.py
```

## Verified Model & Dataset (Phase 5B / 6)

- **Dataset**: `data/raw/Phishing_Email.csv` (18,650 raw rows -> 17,513 valid deduplicated rows: 10,976 legitimate, 6,537 phishing).
- **Selected Model**: `random_forest` (`models/mailshield_random_forest_20261208T053943Z.joblib`), evaluated on a 20% stratified held-out test set (3,503 samples):
  - **Accuracy**: `0.9252` | **Phishing Precision**: `0.8432` | **Phishing Recall**: `0.9824` | **Phishing F1**: `0.9075`
  - **ROC-AUC**: `0.9919` | **PR-AUC**: `0.9875` | **False-Negative Rate**: `0.0176` (`TN=1956, FP=239, FN=23, TP=1285`)
- **Known Limitations**:
  - Confidence scores are uncalibrated Random Forest class probabilities, not a guarantee of safety.
  - Stratified random splitting does not eliminate all near-template campaign leakage without sender/campaign group IDs.

## Demonstration Workflow

1. Launch the application: `.\.venv\Scripts\streamlit.exe run app.py`
2. **Dashboard**: Confirm `Model Status: READY` and `Dataset Readiness: 1 CSV(s)`.
3. **Model Performance**: Inspect the held-out metrics (`0.9252` accuracy, `0.9824` phishing recall) and 2x2 confusion matrix.
4. **Email Analyzer**: Test a phishing-style email (e.g., urgent account verification with an IP-based URL) and a legitimate email (or upload a `.txt`/`.eml` file), comparing the ML classification against static URL/language indicators.
5. **Analysis History**: Filter, search, and delete individual privacy-preserving records.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security Design](docs/SECURITY.md)
- [Development Plan](docs/DEVELOPMENT_PLAN.md)
