"""MAILSHIELD Dataset Insights page."""

import streamlit as st
from config import MODELS_DIR, RAW_DATA_DIR
from src.services.email_analyzer import find_latest_trusted_model


def render_dataset_insights() -> None:
    """Display dataset readiness and provenance summary."""
    st.title("Dataset Insights")
    st.caption("Dataset provenance, class distribution, and validation summary")

    raw_csvs = list(RAW_DATA_DIR.glob("*.csv")) if RAW_DATA_DIR.exists() else []
    if not raw_csvs:
        st.warning(
            "**No raw datasets found in `data/raw/`.**\n\n"
            "Place a labeled phishing/legitimate CSV dataset in `data/raw/` "
            "(see `data/DATASET_MANIFEST.md` for documented public sources) to inspect "
            "class distribution, missing values, duplicates, and source breakdown."
        )
        return

    st.info(f"Detected {len(raw_csvs)} CSV file(s) in `data/raw/`: {[p.name for p in raw_csvs]}")

    _, meta = find_latest_trusted_model(MODELS_DIR)
    if meta and "split_config" in meta:
        split_cfg = meta["split_config"]
        c1, c2, c3 = st.columns(3)
        c1.metric("Deduplicated Records", meta.get("record_count", 0))
        c2.metric("Training Split", split_cfg.get("train_size", 0))
        c3.metric("Held-Out Test Split", split_cfg.get("test_size", 0))

        st.subheader("Split Class Distribution")
        st.json(
            {
                "train_distribution": split_cfg.get("train_distribution", {}),
                "test_distribution": split_cfg.get("test_distribution", {}),
                "exact_content_overlap": split_cfg.get("exact_content_overlap", 0),
            }
        )


render_dataset_insights()
