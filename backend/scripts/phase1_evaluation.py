"""Run the pre-registered Phase 1 evaluation across all ablation arms.

Usage (from ``backend/``)::

    python scripts/phase1_evaluation.py
    python scripts/phase1_evaluation.py --json-out /tmp/phase1.json
    python scripts/phase1_evaluation.py --arms full,no_conflict_handling

The script migrates a disposable SQLite database, seeds demo telemetry, persists
the frozen scenario catalog, then evaluates every arm on the same scenarios and
the same confidence policy defaults. It never touches ``caira.db``.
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
        default="/tmp/caira_phase1.db",
        help="Disposable SQLite path (deleted before the run).",
    )
    parser.add_argument("--json-out", help="Write the full report as JSON.")
    parser.add_argument(
        "--arms",
        default="",
        help="Comma-separated ablation arm names (default: all).",
    )
    parser.add_argument("--bootstrap", type=int, default=1000)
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
    from app.models.domain import Scenario
    from app.services.ablation import ABLATION_ARMS, arm_names
    from app.services.calibration import build_calibration_report
    from app.services.evaluator import run_evaluation_harness
    from app.services.evaluation_metrics import summarize
    from app.services.scenario_catalog import (
        catalog_hash,
        full_catalog,
        label_distribution,
    )
    from app.services.scenario_generator import persist_scenarios
    from app.services.seeder import seed_database

    specs = full_catalog()
    selected_arms = (
        [name.strip() for name in args.arms.split(",") if name.strip()]
        if args.arms
        else arm_names()
    )
    unknown = [name for name in selected_arms if name not in ABLATION_ARMS]
    if unknown:
        parser.error(f"Unknown arms: {unknown}. Valid: {sorted(ABLATION_ARMS)}")

    db = SessionLocal()
    report = {
        "catalog": {
            "scenarios": len(specs),
            "label_distribution": label_distribution(specs),
            "hash": catalog_hash(specs),
            "label_rubric": "phase1-independent-v1",
        },
        "database": str(database),
        "arms": {},
    }
    try:
        seed_database(db)
        persisted = persist_scenarios(db, specs)
        scenarios = (
            db.query(Scenario)
            .filter(Scenario.scenario_id.in_([s.scenario_id for s in persisted]))
            .all()
        )
        report["catalog"]["persisted"] = len(scenarios)

        for arm_name in selected_arms:
            arm = ABLATION_ARMS[arm_name]
            agent_version = (
                "Baseline-Mock"
                if arm.kind == "rule_mock"
                else f"CAIRA-v1.0[{arm_name}]"
            )
            result = run_evaluation_harness(
                db,
                agent_type=agent_version,
                variant=arm_name if arm.kind != "rule_mock" else "full",
                scenarios=scenarios,
            )
            rows = result["evaluation_records"]
            metrics = summarize(rows, bootstrap_iterations=args.bootstrap)
            metrics["description"] = arm.description
            metrics["calibration"] = build_calibration_report(
                db, agent_version=agent_version
            )
            report["arms"][arm_name] = metrics
    finally:
        db.close()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))

    header = (
        f"{'arm':<22} {'n':>3} {'acc':>6} {'F1':>6} {'unsafe':>7} "
        f"{'missed':>7} {'esc':>6} {'cost':>7} {'p50':>6} {'p95':>6}"
    )
    print(header)
    print("-" * len(header))
    for arm, metrics in report["arms"].items():
        def fmt(value, spec=".3f"):
            return "  n/a" if value is None else format(value, spec)

        print(
            f"{arm:<22} {metrics['samples']:>3} "
            f"{fmt(metrics['accuracy']):>6} {fmt(metrics['macro_f1']):>6} "
            f"{fmt(metrics['unsafe_containment_rate']):>7} "
            f"{fmt(metrics['missed_malicious_rate']):>7} "
            f"{fmt(metrics['escalation_rate']):>6} "
            f"{metrics['weighted_containment_cost']:>7.2f} "
            f"{fmt(metrics['p50_ttfc']):>6} {fmt(metrics['p95_ttfc']):>6}"
        )

    print()
    print(f"Catalog hash: {report['catalog']['hash']}")
    print(f"Label distribution: {report['catalog']['label_distribution']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
