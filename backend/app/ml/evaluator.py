from typing import Any
from app.core.constants import TrafficLabel


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def normalize_label(raw: Any) -> str:
    text = str(raw or "").strip().upper()
    if text in {"0", "BENIGN", "NORMAL", "SAFE"}:
        return TrafficLabel.BENIGN.value
    if "DDOS" in text:
        return TrafficLabel.DDOS.value
    if "DOS" in text or "HULK" in text or "SLOWLORIS" in text or "GOLDENEYE" in text:
        return TrafficLabel.DOS.value
    if "SCAN" in text or "RECON" in text or "PORTSCAN" in text:
        return TrafficLabel.PORT_SCAN.value
    if "BRUTE" in text or "PATATOR" in text or "SSH" in text or "FTP" in text:
        return TrafficLabel.BRUTE_FORCE.value
    if "BOT" in text or "BACKDOOR" in text or "WORMS" in text or "SHELLCODE" in text:
        return TrafficLabel.BOTNET.value
    if "WEB" in text or "SQL" in text or "XSS" in text or "EXPLOIT" in text or "INFILTRATION" in text:
        return TrafficLabel.WEB_ATTACK.value
    if text in {t.value for t in TrafficLabel}:
        return text
    if text in {"1", "MALICIOUS", "ATTACK", "ANOMALY", "GENERIC", "FUZZERS", "ANALYSIS"}:
        return TrafficLabel.UNKNOWN.value
    return TrafficLabel.UNKNOWN.value


def compute_classification_evaluation(
    y_true_raw: list[Any],
    y_pred_raw: list[Any],
    mode: str = "BINARY",
) -> dict[str, Any]:
    if not y_true_raw or not y_pred_raw:
        raise ValueError(
            "Ground-truth labels and predicted labels are both required to compute TP, FP, TN, and FN."
        )
    if len(y_true_raw) != len(y_pred_raw):
        raise ValueError("Ground-truth and prediction lists must have equal length.")

    y_true = [normalize_label(v) for v in y_true_raw]
    y_pred = [normalize_label(v) for v in y_pred_raw]

    # Binary view: BENIGN = negative (0), any attack/anomaly label = positive (1)
    tp = sum(1 for t, p in zip(y_true, y_pred) if t != TrafficLabel.BENIGN.value and p != TrafficLabel.BENIGN.value)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == TrafficLabel.BENIGN.value and p != TrafficLabel.BENIGN.value)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == TrafficLabel.BENIGN.value and p == TrafficLabel.BENIGN.value)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t != TrafficLabel.BENIGN.value and p == TrafficLabel.BENIGN.value)

    bin_accuracy = _safe_div(tp + tn, tp + fp + tn + fn)
    bin_precision = _safe_div(tp, tp + fp)
    bin_recall = _safe_div(tp, tp + fn)
    bin_f1 = _safe_div(2 * bin_precision * bin_recall, bin_precision + bin_recall)

    if mode.upper() == "BINARY":
        labels_order = ["BENIGN", "MALICIOUS"]
        t_bin = ["BENIGN" if t == "BENIGN" else "MALICIOUS" for t in y_true]
        p_bin = ["BENIGN" if p == "BENIGN" else "MALICIOUS" for p in y_pred]
        matrix = [
            [tn, fp],
            [fn, tp],
        ]
        per_class = {
            "BENIGN": {
                "tp": tn,
                "fp": fn,
                "tn": tp,
                "fn": fp,
                "precision": _safe_div(tn, tn + fn),
                "recall": _safe_div(tn, tn + fp),
                "f1_score": _safe_div(2 * _safe_div(tn, tn + fn) * _safe_div(tn, tn + fp), _safe_div(tn, tn + fn) + _safe_div(tn, tn + fp)),
                "support": sum(1 for v in t_bin if v == "BENIGN"),
            },
            "MALICIOUS": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "precision": bin_precision,
                "recall": bin_recall,
                "f1_score": bin_f1,
                "support": sum(1 for v in t_bin if v == "MALICIOUS"),
            },
        }
        return {
            "evaluation_mode": "BINARY",
            "sample_count": len(y_true),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "accuracy": bin_accuracy,
            "precision": bin_precision,
            "recall": bin_recall,
            "f1_score": bin_f1,
            "labels_order": labels_order,
            "confusion_matrix": matrix,
            "per_class_metrics": per_class,
        }

    # Multiclass evaluation
    present_labels = sorted(set(y_true) | set(y_pred))
    label_idx = {lbl: idx for idx, lbl in enumerate(present_labels)}
    n = len(present_labels)
    matrix = [[0 for _ in range(n)] for _ in range(n)]
    for t, p in zip(y_true, y_pred):
        matrix[label_idx[t]][label_idx[p]] += 1

    per_class: dict[str, dict[str, Any]] = {}
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    correct_total = 0

    for idx, lbl in enumerate(present_labels):
        c_tp = matrix[idx][idx]
        correct_total += c_tp
        c_fp = sum(matrix[r][idx] for r in range(n) if r != idx)
        c_fn = sum(matrix[idx][c] for c in range(n) if c != idx)
        c_tn = len(y_true) - c_tp - c_fp - c_fn
        c_prec = _safe_div(c_tp, c_tp + c_fp)
        c_rec = _safe_div(c_tp, c_tp + c_fn)
        c_f1 = _safe_div(2 * c_prec * c_rec, c_prec + c_rec)
        support = sum(matrix[idx])
        per_class[lbl] = {
            "tp": c_tp,
            "fp": c_fp,
            "tn": c_tn,
            "fn": c_fn,
            "precision": c_prec,
            "recall": c_rec,
            "f1_score": c_f1,
            "support": support,
        }
        if support > 0:
            precisions.append(c_prec)
            recalls.append(c_rec)
            f1s.append(c_f1)

    mc_accuracy = _safe_div(correct_total, len(y_true))
    macro_precision = _safe_div(sum(precisions), len(precisions))
    macro_recall = _safe_div(sum(recalls), len(recalls))
    macro_f1 = _safe_div(sum(f1s), len(f1s))

    return {
        "evaluation_mode": "MULTICLASS",
        "sample_count": len(y_true),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": mc_accuracy,
        "precision": macro_precision,
        "recall": macro_recall,
        "f1_score": macro_f1,
        "labels_order": present_labels,
        "confusion_matrix": matrix,
        "per_class_metrics": per_class,
    }
