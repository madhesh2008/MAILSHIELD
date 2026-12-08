"""MAILSHIELD Model Performance page."""

import pandas as pd
import streamlit as st
from config import MODELS_DIR
from src.services.email_analyzer import find_latest_trusted_model


def render_model_performance() -> None:
    """Display evaluation metrics from verified model artifacts."""
    st.title("Model Performance")
    st.caption("Held-out test set metrics, confusion matrix, and artifact metadata")

    model_path, meta = find_latest_trusted_model(MODELS_DIR)
    if model_path is None or meta is None:
        st.warning(
            "**No verified model artifact found.**\n\n"
            "Model performance metrics are only displayed from genuine trained artifacts "
            "stored in `models/`. Train a model on a real dataset to view accuracy, "
            "precision, recall, F1-score, ROC-AUC, and the confusion matrix."
        )
        return

    metrics = meta.get("metrics", {})
    st.info(
        f"Active Artifact: `{meta.get('model_id', model_path.stem)}` | "
        f"Model Type: **{meta.get('model_type', 'unknown')}** | "
        f"Trained: `{meta.get('trained_at_utc', 'N/A')}`"
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Accuracy", f"{metrics.get('accuracy', 0.0):.4f}")
    c2.metric("Phishing Precision", f"{metrics.get('precision', 0.0):.4f}")
    c3.metric("Phishing Recall", f"{metrics.get('recall', 0.0):.4f}")
    c4.metric("Phishing F1", f"{metrics.get('f1_score', 0.0):.4f}")

    c5, c6, c7, c8 = st.columns(4)
    c5.metric("Macro F1", f"{metrics.get('macro_f1', 0.0):.4f}")
    c6.metric("Weighted F1", f"{metrics.get('weighted_f1', 0.0):.4f}")
    c7.metric("False-Negative Rate", f"{metrics.get('false_negative_rate', 0.0):.4f}")
    roc_val = metrics.get("roc_auc")
    c8.metric("ROC-AUC", f"{roc_val:.4f}" if roc_val is not None else "N/A")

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
