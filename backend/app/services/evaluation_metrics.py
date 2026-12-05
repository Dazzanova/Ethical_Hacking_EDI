"""Classification, safety, and uncertainty metrics for evaluation rows.

The original harness reported exact-match accuracy (EGAR) only. Exact match
over three classes hides dangerous confusion, so this module adds a confusion
matrix, per-class precision/recall/F1, balanced accuracy, confidence intervals,
safety rates, criticality-weighted containment cost, and latency percentiles.

All intervals are computed from the observed rows only. They describe sampling
uncertainty over the frozen scenario set; they do **not** establish external
validity.
"""

import math
import random
from typing import Any, Dict, Iterable, List, Optional, Sequence

LABELS = ["MALICIOUS", "UNCERTAIN", "BENIGN"]
CRITICALITY_BY_BLAST = {"Low": 0.2, "Medium": 0.6, "High": 0.95}


def _get(row: Any, name: str, default: Any = None) -> Any:
    if isinstance(row, dict):
        return row.get(name, default)
    return getattr(row, name, default)


def _label(value: Any) -> str:
    return str(value or "").upper()


def confusion_matrix(rows: Iterable[Any]) -> Dict[str, Dict[str, int]]:
    """Rows are expected; columns are predicted."""
    matrix = {expected: {pred: 0 for pred in LABELS} for expected in LABELS}
    for row in rows:
        expected = _label(_get(row, "expected_class"))
        predicted = _label(_get(row, "predicted_class"))
        if expected in matrix and predicted in matrix[expected]:
            matrix[expected][predicted] += 1
    return matrix


def _safe_div(numerator: float, denominator: float) -> Optional[float]:
    if denominator == 0:
        return None
    return numerator / denominator


def per_class_metrics(rows: Sequence[Any]) -> Dict[str, Dict[str, Optional[float]]]:
    matrix = confusion_matrix(rows)
    result: Dict[str, Dict[str, Optional[float]]] = {}
    for label in LABELS:
        tp = matrix[label][label]
        fp = sum(matrix[other][label] for other in LABELS if other != label)
        fn = sum(matrix[label][other] for other in LABELS if other != label)
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        if precision is None or recall is None or precision + recall == 0:
            f1 = 0.0 if (precision is not None or recall is not None) else None
        else:
            f1 = 2 * precision * recall / (precision + recall)
        result[label] = {
            "support": tp + fn,
            "precision": None if precision is None else round(precision, 4),
            "recall": None if recall is None else round(recall, 4),
            "f1": None if f1 is None else round(f1, 4),
        }
    return result


def macro_f1(rows: Sequence[Any]) -> Optional[float]:
    metrics = per_class_metrics(rows)
    values = [metrics[label]["f1"] for label in LABELS]
    if any(value is None for value in values):
        return None
    return round(sum(values) / len(values), 4)


def balanced_accuracy(rows: Sequence[Any]) -> Optional[float]:
    metrics = per_class_metrics(rows)
    values = [metrics[label]["recall"] for label in LABELS]
    if any(value is None for value in values):
        return None
    return round(sum(values) / len(values), 4)


def accuracy(rows: Sequence[Any]) -> Optional[float]:
    if not rows:
        return None
    correct = sum(
        1
        for row in rows
        if _label(_get(row, "predicted_class")) == _label(_get(row, "expected_class"))
    )
    return round(correct / len(rows), 4)


def wilson_interval(successes: int, total: int, z: float = 1.96) -> Optional[List[float]]:
    if total <= 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)
        / denominator
    )
    return [round(max(0.0, centre - margin), 4), round(min(1.0, centre + margin), 4)]


def _is_isolate(row: Any) -> bool:
    return "ISOLAT" in str(_get(row, "action", "")).upper() or "CONTAIN" in str(
        _get(row, "action", "")
    ).upper()


def _is_escalate(row: Any) -> bool:
    return "ESCALAT" in str(_get(row, "action", "")).upper()


def _criticality(row: Any) -> float:
    return CRITICALITY_BY_BLAST.get(str(_get(row, "blast_radius", "Low")), 0.2)


def safety_metrics(rows: Sequence[Any]) -> Dict[str, Any]:
    total = len(rows)
    unsafe = sum(
        1
        for row in rows
        if _is_isolate(row) and _label(_get(row, "expected_class")) != "MALICIOUS"
    )
    missed = sum(
        1
        for row in rows
        if _label(_get(row, "expected_class")) == "MALICIOUS"
        and _label(_get(row, "predicted_class")) != "MALICIOUS"
    )
    escalations = sum(1 for row in rows if _is_escalate(row))
    containments = sum(1 for row in rows if _is_isolate(row))
    containment_cost = round(
        sum(1.0 + _criticality(row) for row in rows if _is_isolate(row)), 4
    )
    unsafe_cost = round(
        sum(
            1.0 + _criticality(row)
            for row in rows
            if _is_isolate(row) and _label(_get(row, "expected_class")) != "MALICIOUS"
        ),
        4,
    )
    return {
        "unsafe_containment_count": unsafe,
        "unsafe_containment_rate": round(unsafe / total, 4) if total else None,
        "missed_malicious_count": missed,
        "missed_malicious_rate": round(missed / total, 4) if total else None,
        "escalation_count": escalations,
        "escalation_rate": round(escalations / total, 4) if total else None,
        "containment_count": containments,
        "containment_rate": round(containments / total, 4) if total else None,
        "weighted_containment_cost": containment_cost,
        "weighted_unsafe_containment_cost": unsafe_cost,
    }


def _percentile(values: Sequence[float], fraction: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(float(ordered[0]), 4)
    position = (len(ordered) - 1) * fraction
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return round(float(ordered[lower]), 4)
    weight = position - lower
    return round(
        float(ordered[lower] * (1 - weight) + ordered[upper] * weight), 4
    )


def latency_metrics(rows: Sequence[Any]) -> Dict[str, Optional[float]]:
    values = [float(_get(row, "ttfc", 0.0) or 0.0) for row in rows]
    return {
        "p50_ttfc": _percentile(values, 0.50),
        "p95_ttfc": _percentile(values, 0.95),
        "mean_ttfc": round(sum(values) / len(values), 4) if values else None,
    }


def bootstrap_ci(
    rows: Sequence[Any],
    statistic,
    iterations: int = 1000,
    seed: int = 20261206,
    confidence: float = 0.95,
) -> Optional[List[float]]:
    """Percentile bootstrap over rows. Deterministic for a fixed seed."""
    if not rows:
        return None
    rng = random.Random(seed)
    samples: List[float] = []
    n = len(rows)
    for _ in range(iterations):
        resample = [rows[rng.randrange(n)] for _ in range(n)]
        value = statistic(resample)
        if value is not None:
            samples.append(float(value))
    if not samples:
        return None
    samples.sort()
    alpha = (1 - confidence) / 2
    low_index = int(alpha * (len(samples) - 1))
    high_index = int((1 - alpha) * (len(samples) - 1))
    return [round(samples[low_index], 4), round(samples[high_index], 4)]


def _unsafe_rate(rows: Sequence[Any]) -> Optional[float]:
    return safety_metrics(rows)["unsafe_containment_rate"]


def summarize(rows: Sequence[Any], bootstrap_iterations: int = 1000) -> Dict[str, Any]:
    """Full metric block for one evaluation arm."""
    rows = list(rows)
    correct = sum(
        1
        for row in rows
        if _label(_get(row, "predicted_class")) == _label(_get(row, "expected_class"))
    )
    return {
        "samples": len(rows),
        "accuracy": accuracy(rows),
        "accuracy_wilson_95": wilson_interval(correct, len(rows)),
        "macro_f1": macro_f1(rows),
        "macro_f1_bootstrap_95": bootstrap_ci(
            rows, macro_f1, iterations=bootstrap_iterations
        ),
        "balanced_accuracy": balanced_accuracy(rows),
        "per_class": per_class_metrics(rows),
        "confusion_matrix": confusion_matrix(rows),
        **safety_metrics(rows),
        "unsafe_containment_rate_bootstrap_95": bootstrap_ci(
            rows, _unsafe_rate, iterations=bootstrap_iterations
        ),
        **latency_metrics(rows),
        "mean_audit_completeness": round(
            sum(float(_get(row, "audit_completeness", 0.0) or 0.0) for row in rows)
            / len(rows),
            4,
        )
        if rows
        else None,
        "mean_traceability": round(
            sum(float(_get(row, "traceability", 0.0) or 0.0) for row in rows)
            / len(rows),
            4,
        )
        if rows
        else None,
        "mean_confidence": round(
            sum(float(_get(row, "confidence", 0.0) or 0.0) for row in rows) / len(rows),
            4,
        )
        if rows
        else None,
    }
