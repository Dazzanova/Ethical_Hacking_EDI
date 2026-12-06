"""Reproduce the CAIRA evaluation report on a disposable database.

Usage (from ``backend/``):

    python scripts/evaluation_report.py
    python scripts/evaluation_report.py --database /tmp/eval.db --json-out report.json

The script migrates a fresh SQLite database to head, seeds the demo telemetry
(so the run matches application startup), executes the real tool-based pipeline
for every scenario, and also runs the baseline mock for comparison. It prints a
summary and, optionally, writes the full JSON result.
"""

import argparse
import json
import os
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _summarize(agent_result: dict) -> dict:
    rows = agent_result["evaluation_records"]
    total = len(rows)
    return {
        "synthetic": agent_result["synthetic"],
        "metric_source": agent_result["metric_source"],
        "scenarios": total,
        "egar": round(sum(r.egar for r in rows) / total, 4),
        "false_positive_rate": round(
            sum(1 for r in rows if r.false_positive) / total, 4
        ),
        "audit_completeness": round(
            sum(r.audit_completeness for r in rows) / total, 4
        ),
        "traceability": round(sum(r.traceability for r in rows) / total, 4),
        "avg_confidence": round(sum(r.confidence for r in rows) / total, 4),
        "avg_ttfc": round(sum(r.ttfc for r in rows) / total, 2),
        "per_scenario": [
            {
                "scenario_id": r.scenario_id,
                "scenario_name": r.scenario_name,
                "confidence": round(r.confidence, 4),
                "predicted": r.predicted_class,
                "expected": r.expected_class,
                "action": r.action,
                "egar": r.egar,
                "false_positive": r.false_positive,
                "ttfc": r.ttfc,
            }
            for r in rows
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database",
        default="/tmp/caira_evaluation_report.db",
        help="Disposable SQLite path (deleted before the run).",
    )
    parser.add_argument("--json-out", help="Write the full report as JSON.")
    args = parser.parse_args()

    database = Path(args.database)
    if database.exists():
        database.unlink()
    os.environ["DATABASE_URL"] = f"sqlite:///{database}"
    os.environ["CAIRA_SEED_DEMO_DATA"] = "false"

    os.chdir(BACKEND_ROOT)
    if str(BACKEND_ROOT) not in sys.path:
        sys.path.insert(0, str(BACKEND_ROOT))

    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")

    from app.database import SessionLocal
    from app.services.calibration import build_calibration_report
    from app.services.evaluator import run_evaluation_harness
    from app.services.seeder import seed_database

    db = SessionLocal()
    try:
        seed_database(db)
        delivery = {}
        for agent in ("CAIRA-v1.0", "Baseline-Mock"):
            delivery[agent] = _summarize(
                run_evaluation_harness(db, agent_type=agent)
            )

        report = {
            "database": str(database),
            "seed": "demo telemetry via seed_database",
            "delivery": delivery,
            "calibration": build_calibration_report(
                db, agent_version="CAIRA-v1.0"
            ),
        }
    finally:
        db.close()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))

    header = f"{'scenario':<10} {'conf':>7} {'predicted':<11} {'expected':<11} {'egar':>5}"
    print(header)
    print("-" * len(header))
    for row in report["delivery"]["CAIRA-v1.0"]["per_scenario"]:
        print(
            f"{row['scenario_id']:<10} {row['confidence']:>7.4f} "
            f"{row['predicted']:<11} {row['expected']:<11} {row['egar']:>5.1f}"
        )

    print()
    for agent, summary in report["delivery"].items():
        print(
            f"{agent}: EGAR={summary['egar']:.3f} "
            f"FP={summary['false_positive_rate']:.3f} "
            f"audit={summary['audit_completeness']:.3f} "
            f"trace={summary['traceability']:.3f} "
            f"avg_conf={summary['avg_confidence']:.4f} "
            f"avg_ttfc={summary['avg_ttfc']:.2f}s"
        )
    calibration = report["calibration"]
    print(
        f"Calibration (CAIRA): Brier={calibration['brier_score']:.4f} "
        f"ECE={calibration['expected_calibration_error']:.4f}"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
