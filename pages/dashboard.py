"""MAILSHIELD Dashboard page."""

import streamlit as st
from config import MODELS_DIR, RAW_DATA_DIR
from src.services.email_analyzer import find_latest_trusted_model
from src.services.history import HistoryService


def render_dashboard() -> None:
    """Render the security intelligence dashboard."""
    st.title("Security Intelligence Dashboard")
    st.caption("System readiness, model status, and recent analysis activity")

    model_path, model_meta = find_latest_trusted_model(MODELS_DIR)
    raw_csvs = list(RAW_DATA_DIR.glob("*.csv")) if RAW_DATA_DIR.exists() else []
    history_records = HistoryService().get_records()

    total_analyzed = len(history_records)
    phishing_count = sum(1 for r in history_records if r.get("predicted_label") == "phishing")
    legit_count = sum(1 for r in history_records if r.get("predicted_label") == "legitimate")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Model Status", "READY" if model_path else "MODEL NOT TRAINED")
    with col2:
        st.metric("Dataset Readiness", f"{len(raw_csvs)} CSV(s)" if raw_csvs else "NO DATASET")
    with col3:
        st.metric("Analyzed Emails", total_analyzed)
    with col4:
        st.metric("Phishing / Legitimate", f"{phishing_count} / {legit_count}")

    st.divider()

    if model_path is None:
        st.warning(
            "**MODEL NOT TRAINED** — No verified model artifact is present in `models/`. "
            "ML classification is currently inactive. To activate predictions:\n"
            "1. Place a labeled phishing/legitimate CSV dataset in `data/raw/`.\n"
            "2. Run the training pipeline (`src/models/trainer.py`) to generate a verified `.joblib` artifact."
        )
    else:
        model_type = model_meta.get("model_type", model_path.stem) if model_meta else model_path.stem
        st.success(f"Active trusted model: **{model_type}** (`{model_path.name}`)")

    st.subheader("Recent Analysis Activity")
    if not history_records:
        st.info("No emails have been analyzed yet. Open **Email Analyzer** to inspect an email.")
    else:
        st.dataframe(history_records[:10], use_container_width=True)


render_dashboard()
