"""Run the local drift/recalibration evaluation.

Usage (from ``backend/``)::

    python scripts/drift_report.py
    python scripts/drift_report.py --json-out /tmp/drift.json
    python scripts/drift_report.py --round-size 30 --models oracle,noisy,biased

The script migrates a disposable SQLite database, seeds demo telemetry, builds
the deterministic drift stream, and runs the walk-forward evaluation. It never
touches ``caira.db``.
"""

import argparse
import json
import os
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database",
        default="/tmp/caira_drift.db",
        help="Disposable SQLite path (deleted before the run).",
    )
    parser.add_argument("--json-out", help="Write the full report as JSON.")
    parser.add_argument("--round-size", type=int, default=40)
    parser.add_argument("--seed", type=int, default=20261206)
    parser.add_argument("--bootstrap", type=int, default=200)
    parser.add_argument(
        "--models",
        default="oracle,noisy,biased",
        help="Comma-separated feedback models.",
    )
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
    from app.services.drift_evaluation import run_drift_evaluation
    from app.services.seeder import seed_database

    models = [model.strip() for model in args.models.split(",") if model.strip()]
    db = SessionLocal()
    try:
        seed_database(db)
        report = run_drift_evaluation(
            db,
            round_size=args.round_size,
            seed=args.seed,
            bootstrap_iterations=args.bootstrap,
            feedback_models=models,
        )
    finally:
        db.close()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))

    print(f"Stream hash: {report['stream_hash']}")
    print(f"Calibration rounds: {report['calibrate_rounds']}  Round size: {report['round_size']}")
    print()
    header = (
        f"{'model':<8} {'round':>5} {'transform':<30} "
        f"{'static':>18} {'recalibrated':>18} {'alarm':>5} {'roll':>4}"
    )
    print(header)
    print("-" * len(header))
    for model, arm in report["arms"].items():
        for row in arm["rounds"]:
            static = row["static"]
            recal = row["recalibrated"]
            def fmt(metrics):
                unsafe = metrics.get("unsafe_containment_rate")
                accuracy = metrics.get("accuracy")
                return (
                    f"{'n/a' if unsafe is None else f'{unsafe:.3f}'}/"
                    f"{'n/a' if accuracy is None else f'{accuracy:.3f}'}"
                )

            print(
                f"{model:<8} {row['round']:>5} {row['transform']:<30} "
                f"{fmt(static):>18} {fmt(recal):>18} "
                f"{str(row['alarm']):>5} {str(row['rollback']):>4}"
            )
        summary = arm["summary"]
        print(
            f"  {model} summary: static unsafe={summary['mean_static_unsafe']} "
            f"recal unsafe={summary['mean_recalibrated_unsafe']} "
            f"static acc={summary['mean_static_accuracy']} "
            f"recal acc={summary['mean_recalibrated_accuracy']} "
            f"alarms={summary['alarms']} rollbacks={summary['rollbacks']}"
        )
        print()
    print("Columns are unsafe-containment / accuracy. Higher accuracy is not a")
    print("safety win if unsafe containment rises; read both together.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
