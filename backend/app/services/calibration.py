"""
Calibration reporting for stored evaluation results.

A confidence score is only meaningful if "0.8" has an empirical meaning. This
module turns labelled evaluation rows into a reliability diagram plus Brier
score and Expected Calibration Error (ECE).

Labels follow the harness contract:
- expected MALICIOUS -> positive outcome 1.0
- expected BENIGN    -> positive outcome 0.0
- expected UNCERTAIN -> 0.5 (an intentionally indeterminate label)

ECE uses 10 equal-width confidence bins. Brier and ECE are computed over all
rows; the binary reliability view excludes UNCERTAIN rows so the positive rate
stays interpretable.
"""

from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.domain import Evaluation

_LABEL_TARGETS = {
    "MALICIOUS": 1.0,
    "BENIGN": 0.0,
    "UNCERTAIN": 0.5,
}


def _target(expected_class: str) -> float:
    return _LABEL_TARGETS.get(str(expected_class).upper(), 0.5)


def build_calibration_report(
    db: Session, agent_version: str = "CAIRA-v1.0", bins: int = 10
) -> Dict[str, Any]:
    rows: List[Evaluation] = (
        db.query(Evaluation)
        .filter(Evaluation.agent_version == agent_version)
        .order_by(Evaluation.id.asc())
        .all()
    )

    if not rows:
        return {
            "agent_version": agent_version,
            "samples": 0,
            "brier_score": 0.0,
            "expected_calibration_error": 0.0,
            "reliability_bins": [],
            "binary_samples": 0,
            "label_definition": dict(_LABEL_TARGETS),
        }

    brier = sum((row.confidence - _target(row.expected_class)) ** 2 for row in rows) / len(rows)

    width = 1.0 / bins if bins > 0 else 1.0
    bin_rows: List[List[Evaluation]] = [[] for _ in range(bins)]
    for row in rows:
        index = min(bins - 1, max(0, int(row.confidence / width))) if bins else 0
        bin_rows[index].append(row)

    reliability_bins = []
    ece = 0.0
    for index, bucket in enumerate(bin_rows):
        if not bucket:
            reliability_bins.append(
                {
                    "lower": round(index * width, 2),
                    "upper": round((index + 1) * width, 2),
                    "count": 0,
                    "avg_confidence": None,
                    "empirical_positive_rate": None,
                    "gap": None,
                }
            )
            continue
        avg_conf = sum(row.confidence for row in bucket) / len(bucket)
        avg_target = sum(_target(row.expected_class) for row in bucket) / len(bucket)
        gap = abs(avg_conf - avg_target)
        ece += (len(bucket) / len(rows)) * gap
        reliability_bins.append(
            {
                "lower": round(index * width, 2),
                "upper": round((index + 1) * width, 2),
                "count": len(bucket),
                "avg_confidence": round(avg_conf, 4),
                "empirical_positive_rate": round(avg_target, 4),
                "gap": round(gap, 4),
            }
        )

    binary_rows = [
        row for row in rows if str(row.expected_class).upper() in ("MALICIOUS", "BENIGN")
    ]
    binary_brier = (
        sum(
            (row.confidence - _target(row.expected_class)) ** 2 for row in binary_rows
        )
        / len(binary_rows)
        if binary_rows
        else 0.0
    )

    return {
        "agent_version": agent_version,
        "samples": len(rows),
        "brier_score": round(brier, 4),
        "expected_calibration_error": round(ece, 4),
        "binary_samples": len(binary_rows),
        "binary_brier_score": round(binary_brier, 4),
        "reliability_bins": reliability_bins,
        "label_definition": dict(_LABEL_TARGETS),
    }
