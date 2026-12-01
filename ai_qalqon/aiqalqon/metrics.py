"""Baholash mezonlari: binar va besh sinfli."""
import numpy as np
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)

from .data import CLASSES


def binary_metrics(y_true_attack: np.ndarray, y_pred_attack: np.ndarray,
                   score: np.ndarray | None = None) -> dict:
    """'Hujum' ijobiy sinf. Qiymatlar foizda (ROC AUC bundan mustasno)."""
    t = np.asarray(y_true_attack, bool)
    p = np.asarray(y_pred_attack, bool)
    out = {
        "accuracy": 100 * accuracy_score(t, p),
        "precision": 100 * precision_score(t, p, zero_division=0),
        "recall": 100 * recall_score(t, p, zero_division=0),
        "f1": 100 * f1_score(t, p, zero_division=0),
        "fpr": 100 * float(np.mean(p[~t])) if (~t).any() else 0.0,
    }
    if score is not None:
        out["roc_auc"] = float(roc_auc_score(t, score))
    return out


def multiclass_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    labels = list(range(len(CLASSES)))
    out = {
        "accuracy": 100 * accuracy_score(y_true, y_pred),
        "macro_f1": 100 * f1_score(y_true, y_pred, labels=labels, average="macro",
                                   zero_division=0),
        "confusion": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
    }
    prec = precision_score(y_true, y_pred, labels=labels, average=None, zero_division=0)
    rec = recall_score(y_true, y_pred, labels=labels, average=None, zero_division=0)
    for i, c in enumerate(CLASSES):
        out[f"precision_{c}"] = 100 * float(prec[i])
        out[f"recall_{c}"] = 100 * float(rec[i])
    return out


def detection_by_group(attack_mask: np.ndarray, detected: np.ndarray,
                       novel_mask: np.ndarray) -> dict:
    """Ma'lum va yangi turdagi hujumlarni aniqlash darajasi, %."""
    known = attack_mask & ~novel_mask
    novel = attack_mask & novel_mask
    return {"known": 100 * float(np.mean(detected[known])),
            "novel": 100 * float(np.mean(detected[novel]))}
