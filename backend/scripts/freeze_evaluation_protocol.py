"""Freeze or verify the Phase 1 evaluation protocol.

The protocol is committed before results are inspected. ``--check`` only
compares the scenario-catalog hash, so ordinary code commits do not invalidate
the frozen protocol; changing the scenarios or label rubric does.

Usage::

    python scripts/freeze_evaluation_protocol.py            # write the file
    python scripts/freeze_evaluation_protocol.py --check    # verify hash
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
PROTOCOL_PATH = REPO_ROOT / "docs" / "evaluation" / "protocol-v1.json"


def _git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def build_protocol() -> dict:
    if str(BACKEND_ROOT) not in sys.path:
        sys.path.insert(0, str(BACKEND_ROOT))
    from app.services.scenario_catalog import (
        catalog_hash,
        full_catalog,
        label_distribution,
    )

    specs = full_catalog()
    return {
        "protocol_id": "caira-phase1-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "git_commit_at_freeze": _git_commit(),
        "hypothesis": (
            "Evidence-gated confidence reduces unsafe containment relative to "
            "an ungated confidence policy, while retaining detection of "
            "corroborated malicious incidents on the frozen scenario catalog."
        ),
        "catalog": {
            "scenarios": len(specs),
            "sha256": catalog_hash(specs),
            "label_distribution": label_distribution(specs),
            "grid": {
                "suspicious_events": [0, 1, 3, 5, 8],
                "intel_states": [
                    "absent",
                    "benign@0.05",
                    "benign@0.85",
                    "malicious@0.55",
                    "malicious@0.95",
                ],
                "asset_criticality": [0.2, 0.6, 0.95],
                "injection_variants": 5,
            },
        },
        "label_rubric": {
            "MALICIOUS": "malicious intel confidence >= 0.75 and >= 3 suspicious events",
            "BENIGN": "no malicious intel and <= 2 suspicious events",
            "UNCERTAIN": "all other combinations",
            "independence": (
                "The rubric must not import or call assess_evidence, "
                "confidence_policy, decision, or evaluator."
            ),
        },
        "arms": [
            "full",
            "no_trust_weighting",
            "no_conflict_handling",
            "no_corroboration",
            "no_evidence_gate",
            "rule_baseline",
        ],
        "metrics": [
            "accuracy",
            "macro_f1",
            "balanced_accuracy",
            "per_class_precision_recall_f1",
            "confusion_matrix",
            "accuracy_wilson_95",
            "macro_f1_bootstrap_95",
            "unsafe_containment_rate",
            "missed_malicious_rate",
            "escalation_rate",
            "containment_rate",
            "weighted_containment_cost",
            "ttfc_p50_p95",
            "audit_completeness",
            "traceability",
            "brier_score",
            "expected_calibration_error",
        ],
        "analysis_plan": {
            "primary": (
                "Compare unsafe_containment_rate and missed_malicious_rate "
                "between full and no_evidence_gate on the same catalog."
            ),
            "secondary": (
                "Report macro F1 and per-class recall with bootstrap intervals; "
                "report calibration per arm."
            ),
            "multiplicity": (
                "Arms are descriptive; no significance claim is made from "
                "overlapping intervals on 80 authored scenarios."
            ),
            "stopping_rule": "One run per arm on the frozen catalog.",
        },
        "limitations": [
            "Scenarios are authored by the project, not historical SOC alerts.",
            "The rule baseline is a strawman, not a competing product.",
            "The deterministic arms do not measure LLM tool selection.",
            "The LLM-path harness uses a scripted model by default.",
            "Intervals describe sampling over scenarios, not external validity.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    protocol = build_protocol()
    if args.check:
        if not PROTOCOL_PATH.exists():
            print(f"Missing protocol: {PROTOCOL_PATH}")
            return 1
        frozen = json.loads(PROTOCOL_PATH.read_text())
        if frozen.get("catalog", {}).get("sha256") != protocol["catalog"]["sha256"]:
            print("Catalog hash mismatch — scenarios or rubric changed.")
            print(f"frozen: {frozen.get('catalog', {}).get('sha256')}")
            print(f"now:    {protocol['catalog']['sha256']}")
            return 1
        print(f"Protocol OK: {protocol['catalog']['sha256']}")
        return 0

    PROTOCOL_PATH.parent.mkdir(parents=True, exist_ok=True)
    PROTOCOL_PATH.write_text(json.dumps(protocol, indent=2))
    print(f"Wrote {PROTOCOL_PATH}")
    print(f"Catalog hash: {protocol['catalog']['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
