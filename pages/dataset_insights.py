"""MAILSHIELD Dataset Insights — Data Laboratory."""

import streamlit as st
from config import MODELS_DIR, RAW_DATA_DIR
from src.services.email_analyzer import find_latest_trusted_model
from src.ui.components import render_instrument_tile, render_page_header


def render_dataset_insights() -> None:
    """Display dataset readiness, split distribution, and provenance summary."""
    raw_csvs = list(RAW_DATA_DIR.glob("*.csv")) if RAW_DATA_DIR.exists() else []
    st.markdown(
        render_page_header(
            "Dataset Insights",
            "Dataset provenance, class distribution, and validation summary",
            badge_text=f"{len(raw_csvs)} RAW CSV" if raw_csvs else "NO DATASET",
            badge_color="#06B6D4" if raw_csvs else "#F59E0B",
        ),
        unsafe_allow_html=True,
    )

    if not raw_csvs:
        st.warning(
            "**No raw datasets found in `data/raw/`.**\n\n"
            "Place a labeled phishing/legitimate CSV dataset in `data/raw/` "
            "(see `data/DATASET_MANIFEST.md` for documented public sources)."
        )
        return

    st.info(f"Detected {len(raw_csvs)} CSV file(s) in `data/raw/`: {[p.name for p in raw_csvs]}")

    _, meta = find_latest_trusted_model(MODELS_DIR)
    if meta and "split_config" in meta:
        split_cfg = meta["split_config"]
        c1, c2, c3 = st.columns(3)
        c1.markdown(render_instrument_tile("Deduplicated Records", str(meta.get("record_count", 0)), "#2563EB"), unsafe_allow_html=True)
        c2.markdown(render_instrument_tile("Training Split (80%)", str(split_cfg.get("train_size", 0)), "#06B6D4"), unsafe_allow_html=True)
        c3.markdown(render_instrument_tile("Held-Out Test Split (20%)", str(split_cfg.get("test_size", 0)), "#38BDF8"), unsafe_allow_html=True)

        st.subheader("Split Class Distribution")
        st.json(
            {
                "train_distribution": split_cfg.get("train_distribution", {}),
                "test_distribution": split_cfg.get("test_distribution", {}),
                "exact_content_overlap": split_cfg.get("exact_content_overlap", 0),
            }
        )


render_dataset_insights()
