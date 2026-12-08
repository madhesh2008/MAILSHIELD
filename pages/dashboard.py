"""MAILSHIELD Dashboard — Security Command Center."""

import streamlit as st
from config import MODELS_DIR, RAW_DATA_DIR
from src.services.email_analyzer import find_latest_trusted_model
from src.services.history import HistoryService
from src.ui.components import render_instrument_tile, render_page_header


def render_dashboard() -> None:
    """Render the security command center dashboard."""
    model_path, model_meta = find_latest_trusted_model(MODELS_DIR)
    raw_csvs = list(RAW_DATA_DIR.glob("*.csv")) if RAW_DATA_DIR.exists() else []
    history_records = HistoryService().get_records()

    total_analyzed = len(history_records)
    phishing_count = sum(1 for r in history_records if r.get("predicted_label") == "phishing")
    legit_count = sum(1 for r in history_records if r.get("predicted_label") == "legitimate")

    badge = "SYSTEM READY" if model_path else "MODEL NOT TRAINED"
    badge_color = "#06B6D4" if model_path else "#F59E0B"
    st.markdown(
        render_page_header(
            "Security Command Center",
            "System readiness, verified model status, and local analysis ledger",
            badge_text=badge,
            badge_color=badge_color,
        ),
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(
            render_instrument_tile(
                "Model Status",
                "READY" if model_path else "NOT TRAINED",
                accent="#06B6D4" if model_path else "#F59E0B",
                note=str(model_meta.get("model_type", "")) if model_meta else "No artifact in models/",
            ),
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            render_instrument_tile(
                "Dataset Readiness",
                f"{len(raw_csvs)} CSV(s)" if raw_csvs else "NO DATASET",
                accent="#2563EB" if raw_csvs else "#F59E0B",
                note="data/raw/",
            ),
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            render_instrument_tile("Analyzed Emails", str(total_analyzed), accent="#38BDF8"),
            unsafe_allow_html=True,
        )
    with c4:
        st.markdown(
            render_instrument_tile(
                "Phishing / Legitimate",
                f"{phishing_count} / {legit_count}",
                accent="#EF4444" if phishing_count > 0 else "#06B6D4",
            ),
            unsafe_allow_html=True,
        )

    if model_path is None:
        st.warning(
            "**MODEL NOT TRAINED** — No verified model artifact is present in `models/`. "
            "Place a labeled CSV in `data/raw/` and run `src/models/trainer.py`."
        )
    else:
        st.info("Active trusted model ready. Select **Email Analyzer** in the sidebar to inspect an email.")

    st.subheader("Recent Analysis Activity")
    if not history_records:
        st.info("No emails have been analyzed yet. Open **Email Analyzer** to inspect an email.")
    else:
        st.dataframe(history_records[:10], use_container_width=True)


render_dashboard()
