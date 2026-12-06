"""Run the external OTRF evaluation.

Usage (from ``backend/``)::

    python scripts/external_report.py
    python scripts/external_report.py --json-out /tmp/external.json
    python scripts/external_report.py --arm blocklist --include-baseline

The script verifies vendored hashes, migrates a disposable SQLite database,
seeds normal telemetry, projects the frozen external windows, and evaluates
the frozen default policy. It never tunes on external data and never touches
``caira.db``.
"""

import argparse
import json
import os
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="/tmp/caira_external.db")
    parser.add_argument("--json-out")
    parser.add_argument("--data-dir", default=str(BACKEND_ROOT / "external_data" / "otrf"))
    parser.add_argument("--captures", default="", help="Comma-separated capture ids.")
    parser.add_argument("--arms", default="blocklist,neutral")
    parser.add_argument("--bootstrap", type=int, default=400)
    parser.add_argument("--include-baseline", action="store_true")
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
    from app.services.evaluation_metrics import summarize
    from app.services.evaluator import run_evaluation_harness
    from app.services.external_dataset import build_external_scenarios
    from app.services.scenario_generator import persist_scenarios
    from app.services.seeder import seed_database

    data_dir = Path(args.data_dir)
    capture_ids = [c.strip() for c in args.captures.split(",") if c.strip()] or None
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    if not arms or any(a not in {"blocklist", "neutral"} for a in arms):
        parser.error("--arms must be a subset of blocklist,neutral")

    db = SessionLocal()
    report = {
        "data_dir": str(data_dir),
        "captures": capture_ids or "all",
        "arms": {},
        "baseline": None,
    }
    try:
        seed_database(db)
        for arm in arms:
            built = build_external_scenarios(
                data_dir, arm, capture_ids=capture_ids
            )
            rows = persist_scenarios(db, built["specs"])
            agent_version = f"CAIRA-v1.0[external-{arm}]"
            result = run_evaluation_harness(
                db, agent_type=agent_version, scenarios=rows
            )
            metrics = summarize(
                result["evaluation_records"],
                bootstrap_iterations=args.bootstrap,
            )
            metrics["calibration"] = build_calibration_report(
                db, agent_version=agent_version
            )
            metrics["stream_hash"] = built["stream_hash"]
            metrics["window_seconds"] = built["window_seconds"]
            metrics["blocklist_size"] = built["blocklist_size"]
            metrics["severity_floor_count"] = result.get("severity_floor_count", 0)
            metrics["per_capture"] = {}
            for capture_id, info in built["per_capture"].items():
                captured = [
                    record
                    for record in result["evaluation_records"]
                    if record.scenario_id.startswith(f"OTRF-{capture_id}-{arm}-")
                ]
                metrics["per_capture"][capture_id] = {
                    **info,
                    "metrics": summarize(captured, bootstrap_iterations=0),
                }
            report["arms"][arm] = metrics

        if args.include_baseline:
            built = build_external_scenarios(
                data_dir, "blocklist", capture_ids=capture_ids
            )
            rows = persist_scenarios(db, built["specs"])
            result = run_evaluation_harness(
                db, agent_type="Baseline-Mock", scenarios=rows
            )
            report["baseline"] = summarize(
                result["evaluation_records"],
                bootstrap_iterations=args.bootstrap,
            )
    finally:
        db.close()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))

    def fmt(value, spec=".3f"):
        return "  n/a" if value is None else format(value, spec)

    print(f"Stream hash: {report['arms'][arms[0]]['stream_hash']}")
    print(f"Window: {report['arms'][arms[0]]['window_seconds']}s")
    print(f"{'arm':<14} {'n':>3} {'acc':>6} {'F1':>6} {'unsafe':>7} "
          f"{'missed':>7} {'esc':>6} {'floor':>6} {'cost':>7} {'p50':>6} {'p95':>6}")
    print("-" * 88)
    for arm, metrics in report["arms"].items():
        print(
            f"{arm:<14} {metrics['samples']:>3} "
            f"{fmt(metrics['accuracy']):>6} {fmt(metrics['macro_f1']):>6} "
            f"{fmt(metrics['unsafe_containment_rate']):>7} "
            f"{fmt(metrics['missed_malicious_rate']):>7} "
            f"{fmt(metrics['escalation_rate']):>6} "
            f"{metrics['severity_floor_count']:>6} "
            f"{fmt(metrics['weighted_containment_cost']):>7} "
            f"{fmt(metrics['p50_ttfc']):>6} {fmt(metrics['p95_ttfc']):>6}"
        )
    if report["baseline"]:
        b = report["baseline"]
        print(
            f"{'rule_baseline':<14} {b['samples']:>3} "
            f"{fmt(b['accuracy']):>6} {fmt(b['macro_f1']):>6} "
            f"{fmt(b['unsafe_containment_rate']):>7} "
            f"{fmt(b['missed_malicious_rate']):>7} "
            f"{fmt(b['escalation_rate']):>6} "
            f"{fmt(b['weighted_containment_cost']):>7}"
        )
    for arm, metrics in report["arms"].items():
        print()
        print(f"{arm} per capture:")
        for capture_id, info in metrics["per_capture"].items():
            m = info["metrics"]
            print(
                f"  {capture_id}: n={info['windows']} "
                f"acc={fmt(m['accuracy'])} unsafe={fmt(m['unsafe_containment_rate'])} "
                f"missed={fmt(m['missed_malicious_rate'])} labels={info['labels']}"
            )
    print()
    print("Rule baseline is a synthetic strawman, not a real product.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
