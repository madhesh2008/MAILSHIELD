# MAILSHIELD — Local Demonstration Guide

## 1. Launch Command
```powershell
.\.venv\Scripts\streamlit.exe run app.py
```
Open `http://localhost:8501` in your browser.

## 2. Step-by-Step Demonstration Script
1. **Dashboard**: Point out `Model Status: READY (random_forest)`, `Dataset Readiness: 1 CSV(s)`, and the local analysis ledger.
2. **Model Performance**: Show the held-out test metrics (`0.9252` accuracy, `0.9824` phishing recall, `0.9919` ROC-AUC) and the 2x2 confusion matrix (`TN=1956, FP=239, FN=23, TP=1285`).
3. **Dataset Insights**: Show the 17,513 deduplicated records and 80/20 stratified split (`14,010` train / `3,503` test).
4. **Email Analyzer**: Test the synthetic examples below, highlighting the 5-stage sequence, the **Threat Tachometer**, and the separation between ML classification and static heuristic indicators.
5. **Analysis History**: Demonstrate search, classification filtering, and individual record deletion.

## 3. Synthetic Demonstration Examples (Test-Only)
- **Example A (Legitimate Business)**:
  - Sender: `colleague@company.example`
  - Subject: `Q4 Project Sync Notes`
  - Body: `Hi team, please review the attached quarterly project notes before tomorrow's 10am sync.`
- **Example B (Suspicious Credential Request)**:
  - Sender: `Security Team <alert@verify-account.example>`
  - Subject: `URGENT: Verify your account`
  - Body: `Immediate action required. Your account will be suspended unless you confirm your password at http://192.168.1.50/login.`
- **Example C (Urgent Action / Shortener)**:
  - Sender: `billing@service.example`
  - Subject: `Payment Overdue`
  - Body: `Your payment is overdue. Update your billing details within 24 hours at http://bit.ly/update-now.`
