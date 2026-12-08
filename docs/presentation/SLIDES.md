# MAILSHIELD — Project Presentation (15 Slides)

---
## Slide 1: Title
**MAILSHIELD** — Intelligent Phishing Email Detection System
*Detect. Analyze. Protect.*

---
## Slide 2: Introduction
- Email phishing is a leading vector for credential theft and social engineering.
- MAILSHIELD provides an offline-capable, ML-powered diagnostic workstation.

---
## Slide 3: Problem Statement
- Rule-based filters miss evolving phishing phrasing.
- Cloud-based scanners expose sensitive email content to third parties.

---
## Slide 4: Objectives
- Validate & deduplicate real phishing/legitimate email datasets.
- Extract static text, URL, and email metadata features safely.
- Train, compare, and evaluate Scikit-learn classifiers without data leakage.

---
## Slide 5: Proposed Solution
- Integrated Python + Scikit-learn + Streamlit application.
- Separates ML classification from static heuristic indicators.

---
## Slide 6: System Architecture
- `src/data/` -> `src/features/` -> `src/models/` -> `src/services/` -> `pages/`.

---
## Slide 7: Dataset
- `Phishing_Email.csv`: 18,650 raw rows -> 17,513 valid deduplicated rows.
- 80/20 stratified split: 14,010 training / 3,503 held-out test.

---
## Slide 8: Preprocessing & Feature Engineering
- NFKC Unicode normalization, safe `HTMLParser` stripping, normalized-content hashing.
- Sparse `ColumnTransformer`: TF-IDF (unigrams/bigrams) + text stats + static URL features + email metadata.

---
## Slide 9: Machine Learning Methodology
- Compared Logistic Regression, Multinomial Naive Bayes, and Random Forest.
- TF-IDF fitted strictly on training data; `random_state=42`.

---
## Slide 10: Application Modules
- Dashboard, Email Analyzer, Model Performance, Dataset Insights, Analysis History.

---
## Slide 11: Threat Tachometer & Analysis Workflow
- 5-stage pipeline: Ingestion -> Normalization -> Feature Extraction -> Classification -> Threat Report.
- Categorical dial: `CLEAR`, `CAUTION`, `DANGER`, `UNAVAILABLE`.

---
## Slide 12: Performance Evaluation (Held-Out Test Set)
- **Random Forest**: Accuracy `0.9252`, Phishing Recall `0.9824`, Phishing F1 `0.9075`, ROC-AUC `0.9919`.
- Confusion Matrix: `TN=1956, FP=239, FN=23, TP=1285`.

---
## Slide 13: Security & Privacy
- No attachment execution, no URL fetching, no `unsafe_allow_html=True` on untrusted input.
- Privacy-preserving local history (no full email bodies stored).

---
## Slide 14: Limitations & Future Scope
- Uncalibrated Random Forest probabilities; random stratified split limitations.
- Future: probability calibration and group-aware campaign splitting.

---
## Slide 15: Conclusion
- Verified, reproducible, 38-test-backed phishing detection system ready for local demonstration.
