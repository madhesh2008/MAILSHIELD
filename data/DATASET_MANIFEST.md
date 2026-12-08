# MAILSHIELD Dataset Manifest

## Acquisition Status
**Blocked (Manual Download Required)**: No raw phishing/legitimate dataset is currently present in `data/raw/`. Kaggle datasets require authenticated download, and MAILSHIELD never requests or stores user credentials.

## Candidate Public Datasets

| Dataset | Source | License | Labels | Notes |
|---|---|---|---|---|
| **Phishing Email Dataset** (Naser Abdullah Alam) | `https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset` | CC BY-SA 4.0 | Phishing / Legitimate | Aggregates Enron, Ling, CEAS, Nazario, Nigerian, SpamAssassin. |
| **Phishing Email Detection** (Subhadeep Chakraborty) | `https://www.kaggle.com/datasets/subhajournal/phishingemails` | Kaggle Open Data | `Phishing Email` / `Safe Email` | Requires column mapping (`Email Text` -> `email_text`, `Email Type` -> `label`). |
| **SpamAssassin Public Corpus** | `https://spamassassin.apache.org/old/publiccorpus/` | Research use (sender copyright) | Spam / Ham | **Not directly equivalent to phishing**; do not silently map spam -> phishing. |

## Manual Acquisition Instructions
1. Download one of the Kaggle phishing datasets above.
2. Place the unmodified `.csv` file in `data/raw/`.
3. Run training via:
   ```powershell
   .\.venv\Scripts\python.exe -m src.models.trainer --data data/raw/<filename>.csv
   ```
