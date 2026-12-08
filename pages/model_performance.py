"""MAILSHIELD Model Performance — Intelligence Console."""

import pandas as pd
import streamlit as st
from config import MODELS_DIR
from src.services.email_analyzer import find_latest_trusted_model
from src.ui.components import render_instrument_tile, render_page_header


def render_model_performance() -> None:
    """Display held-out evaluation metrics from verified model artifacts."""
    model_path, meta = find_latest_trusted_model(MODELS_DIR)
    st.markdown(
        render_page_header(
            "Model Performance",
            "Held-out test set metrics, confusion matrix, and artifact metadata",
            badge_text="HELD-OUT TEST" if meta else "UNAVAILABLE",
            badge_color="#06B6D4" if meta else "#F59E0B",
        ),
        unsafe_allow_html=True,
    )

    if model_path is None or meta is None:
        st.warning(
            "**No verified model artifact found.**\n\n"
            "Model performance metrics are only displayed from genuine trained artifacts "
            "stored in `models/`."
        )
        return

    metrics = meta.get("metrics", {})
    st.info(
        f"Active Artifact: `{meta.get('model_id', model_path.stem)}` | "
        f"Model Type: **{meta.get('model_type', 'unknown')}** | "
        f"Trained: `{meta.get('trained_at_utc', 'N/A')}`"
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(render_instrument_tile("Accuracy", f"{metrics.get('accuracy', 0.0):.4f}", "#2563EB"), unsafe_allow_html=True)
    c2.markdown(render_instrument_tile("Phishing Precision", f"{metrics.get('precision', 0.0):.4f}", "#06B6D4"), unsafe_allow_html=True)
    c3.markdown(render_instrument_tile("Phishing Recall", f"{metrics.get('recall', 0.0):.4f}", "#06B6D4"), unsafe_allow_html=True)
    c4.markdown(render_instrument_tile("Phishing F1", f"{metrics.get('f1_score', 0.0):.4f}", "#2563EB"), unsafe_allow_html=True)

    c5, c6, c7, c8 = st.columns(4)
    c5.markdown(render_instrument_tile("Macro F1", f"{metrics.get('macro_f1', 0.0):.4f}", "#38BDF8"), unsafe_allow_html=True)
    c6.markdown(render_instrument_tile("Weighted F1", f"{metrics.get('weighted_f1', 0.0):.4f}", "#38BDF8"), unsafe_allow_html=True)
    c7.markdown(render_instrument_tile("False-Negative Rate", f"{metrics.get('false_negative_rate', 0.0):.4f}", "#EF4444"), unsafe_allow_html=True)
    roc_val = metrics.get("roc_auc")
    c8.markdown(render_instrument_tile("ROC-AUC", f"{roc_val:.4f}" if roc_val is not None else "N/A", "#06B6D4"), unsafe_allow_html=True)

    st.subheader("Held-Out Confusion Matrix")
    cm = metrics.get("confusion_matrix", {})
    matrix = cm.get("matrix")
    labels = cm.get("labels", ["legitimate", "phishing"])
    if matrix:
        cm_df = pd.DataFrame(
            matrix,
            index=[f"Actual: {lbl}" for lbl in labels],
            columns=[f"Predicted: {lbl}" for lbl in labels],
        )
        st.dataframe(cm_df, use_container_width=True)
    else:
        st.json(cm)

    with st.expander("Artifact & Split Metadata"):
        st.json({k: v for k, v in meta.items() if k != "metrics"})


render_model_performance()
