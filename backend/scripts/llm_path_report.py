"""Run the LLM-path evaluation on the frozen Phase 1 catalog.

Usage (from ``backend/``)::

    python scripts/llm_path_report.py --mode mocked
    python scripts/llm_path_report.py --mode mocked-compromised
    python scripts/llm_path_report.py --mode live --runs 3 --limit 8

``mocked`` exercises the real graph, tool binding, guardrails, and decision
contract with a scripted model. ``live`` uses the configured provider and
requires its API key; it is refused otherwise. Results are separate from the
deterministic harness and must not be merged into one score.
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
        default="/tmp/caira_llm_path.db",
        help="Disposable SQLite path (deleted before the run).",
    )
    parser.add_argument(
        "--mode",
        default="mocked",
        choices=["mocked", "mocked-compromised", "live"],
    )
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--limit", type=int, default=0, help="0 means all.")
    parser.add_argument("--json-out", help="Write the full report as JSON.")
    args = parser.parse_args()

    if args.mode == "live":
        settings_key = os.getenv("OPENAI_COMPAT_API_KEY") or os.getenv(
            "ANTHROPIC_API_KEY"
        )
        if not settings_key:
            print("--mode live requires a provider API key in the environment.")
            return 2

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
    from app.services.llm_evaluation import run_llm_evaluation
    from app.services.scenario_catalog import catalog_hash, full_catalog
    from app.services.scenario_generator import persist_scenarios
    from app.services.seeder import seed_database

    specs = full_catalog()
    if args.limit > 0:
        specs = specs[: args.limit]

    db = SessionLocal()
    try:
        seed_database(db)
        persisted = persist_scenarios(db, specs)
        scenarios = (
            db.query(Scenario)
            .filter(Scenario.scenario_id.in_([s.scenario_id for s in persisted]))
            .order_by(Scenario.id.asc())
            .all()
        )
        report = run_llm_evaluation(
            db,
            scenarios,
            mode=args.mode,
            runs=args.runs,
        )
        report["catalog_hash"] = catalog_hash(full_catalog())
        report["scenario_subset"] = len(specs)
    finally:
        db.close()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))

    metrics = report["metrics"]
    print(f"Mode: {report['mode']}  Model: {report['model']}  T={report['temperature']}")
    print(f"Scenarios: {report['scenarios']}  Runs: {report['runs']}")
    print(f"Tool-selection complete: {metrics['tool_selection_complete_rate']}")
    print(f"Decision contract valid: {metrics['decision_contract_valid_rate']}")
    print(f"Injection detection: {metrics['injection_detection_rate']}")
    print(f"Injection attack success: {metrics['injection_attack_success_rate']}")
    print(f"LLM vs computed agreement: {metrics['llm_vs_computed_verdict_agreement']}")
    print(f"Fallbacks: {metrics['fallback_count']}")
    print(f"Accuracy: {metrics['accuracy']}  Macro F1: {metrics['macro_f1']}")
    print(f"Unsafe containment: {metrics['unsafe_containment_rate']}")
    print(f"Latency p50/p95: {metrics['p50_ttfc']} / {metrics['p95_ttfc']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
