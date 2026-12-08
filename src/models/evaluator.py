"""Model evaluation and comparison utilities for MAILSHIELD."""

from typing import Any
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_predictions(
    y_true: Any,
    y_pred: Any,
    y_prob: Any = None,
    pos_label: str = "phishing",
    neg_label: str = "legitimate",
) -> dict[str, Any]:
    """Compute comprehensive classification metrics on isolated test predictions.

    Handles undefined metrics (zero division) and missing probability estimates
    gracefully.
    """
    y_true_arr = np.asarray(y_true)
    y_pred_arr = np.asarray(y_pred)

    acc = float(accuracy_score(y_true_arr, y_pred_arr))
    prec = float(precision_score(y_true_arr, y_pred_arr, pos_label=pos_label, zero_division=0))
    rec = float(recall_score(y_true_arr, y_pred_arr, pos_label=pos_label, zero_division=0))
    f1 = float(f1_score(y_true_arr, y_pred_arr, pos_label=pos_label, zero_division=0))
    macro_f1 = float(f1_score(y_true_arr, y_pred_arr, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true_arr, y_pred_arr, average="weighted", zero_division=0))

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[neg_label, pos_label])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    report = classification_report(
        y_true_arr,
        y_pred_arr,
        labels=[neg_label, pos_label],
        output_dict=True,
        zero_division=0,
    )

    roc_auc: float | None = None
    pr_auc: float | None = None
    if y_prob is not None:
        y_bin = (y_true_arr == pos_label).astype(int)
        if len(np.unique(y_bin)) == 2:
            y_prob_arr = np.asarray(y_prob, dtype=float)
            roc_auc = float(roc_auc_score(y_bin, y_prob_arr))
            pr_auc = float(average_precision_score(y_bin, y_prob_arr))

    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1_score": f1,
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "false_negative_rate": fnr,
        "confusion_matrix": {
            "labels": [neg_label, pos_label],
            "matrix": cm.tolist(),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "classification_report": report,
    }


def select_best_model(comparison_rows: list[dict[str, Any]]) -> str | None:
    """Select preferred model prioritizing phishing recall, then F1-score."""
    if not comparison_rows:
        return None
    ranked = sorted(
        comparison_rows,
        key=lambda r: (r["metrics"]["recall"], r["metrics"]["f1_score"], r["metrics"]["accuracy"]),
        reverse=True,
    )
    return str(ranked[0]["model_name"])
