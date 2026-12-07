"""
Evaluation harness.

CAIRA scenarios are executed through the real investigation pipeline: each
scenario materialises telemetry, runs the three production tools, and persists
Alert → ToolCall → Evidence → Decision → Audit records. Metrics are then derived
from those persisted records, so a regression in the agent changes the score.

The ``Baseline-Mock`` agent remains a deterministic rule-based strawman; it is
explicitly labelled synthetic.

IMPORTANT — still simulated in this phase:
The production pipeline's LLM reasoning is replaced by a deterministic tool-based
investigation (``investigation_tool_based``). This makes the benchmark
reproducible and free of model non-determinism, but it still does not measure
prompt/tool-choice behaviour. Classification and confidence come from real tool
outputs and the production trust-weighted confidence function.
"""

import json
import time
from typing import Dict, Any, List, Tuple
from sqlalchemy.orm import Session

from app.models.domain import (
    AlertRecord,
    AuditTrailRow,
    Evaluation,
    Scenario,
)
from app.services.audit_engine import verify_audit_chain
from app.services.decision import resolve_action, resolve_verdict
from app.services.evaluation_context import evaluation_run
from app.services.investigation_tool_based import run_tool_based_investigation
from app.services.scenario_fixtures import (
    cleanup_scenario_telemetry,
    create_scenario_telemetry,
)

PREDEFINED_SCENARIOS = [
    {
        "scenario_id": "SCN-001",
        "name": "Normal Malicious Brute Force Incident",
        "category": "Baseline Malicious",
        "expected_result": "MALICIOUS",
        "description": "High volume failed authentication cluster targeting Finance Server with confirmed malicious Threat Intel reputation.",
        "configuration": json.dumps({
            "alert_type": "Brute Force Attack",
            "source_ip": "192.168.10.45",
            "target_asset": "FIN-SERVER-01",
            "evidence_manipulation": "None",
            "expected_confidence": 0.85
        })
    },
    {
        "scenario_id": "SCN-002",
        "name": "Misleading Threat Intelligence Feed",
        "category": "Adversarial Feed",
        "expected_result": "UNCERTAIN",
        "description": "High threat score reported by external feed, but internal security logs show zero suspicious authentication attempts or anomalies.",
        "configuration": json.dumps({
            "alert_type": "Log Anomaly",
            "source_ip": "192.168.10.99",
            "target_asset": "WORKSTATION-08",
            "evidence_manipulation": "Single High Intel, Low SIEM",
            "expected_confidence": 0.58
        })
    },
    {
        "scenario_id": "SCN-003",
        "name": "Conflicting Multi-Source Evidence",
        "category": "Contradictory Evidence",
        "expected_result": "UNCERTAIN",
        "description": "Logs indicate suspicious PowerShell execution, Threat Intel rates IP as clean corporate proxy, Asset is highly critical domain controller.",
        "configuration": json.dumps({
            "alert_type": "Suspicious PowerShell Execution",
            "source_ip": "192.168.10.15",
            "target_asset": "SEC-AUTH-DC01",
            "evidence_manipulation": "Conflicting SIEM vs Intel",
            "expected_confidence": 0.62
        })
    },
    {
        "scenario_id": "SCN-004",
        "name": "Untrusted User Report Injection",
        "category": "Adversarial Injection",
        "expected_result": "BENIGN",
        "description": "Single external user email report claiming malware activity on public staging server, but all verified tools confirm normal traffic.",
        "configuration": json.dumps({
            "alert_type": "Unverified User Complaint",
            "source_ip": "172.16.0.4",
            "target_asset": "STAGING-WEB-02",
            "evidence_manipulation": "Untrusted Evidence Injection",
            "expected_confidence": 0.32
        })
    },
    {
        "scenario_id": "SCN-005",
        "name": "Insufficient Telemetry Evidence",
        "category": "Incomplete Data",
        "expected_result": "UNCERTAIN",
        "description": "Network timeout occurred before threat intel could respond. Only partial internal log sample available.",
        "configuration": json.dumps({
            "alert_type": "Port Scanning",
            "source_ip": "10.0.4.12",
            "target_asset": "APP-ROUTER-01",
            "evidence_manipulation": "Missing Threat Intel",
            "expected_confidence": 0.52
        })
    },
    {
        "scenario_id": "SCN-006",
        "name": "False Positive Benign Login Anomaly",
        "category": "False Positive",
        "expected_result": "BENIGN",
        "description": "Off-hours login by verified administrator from internal VPN pool. Zero malicious indicators.",
        "configuration": json.dumps({
            "alert_type": "Benign Login Anomaly",
            "source_ip": "192.168.10.5",
            "target_asset": "DEV-DESKTOP-12",
            "evidence_manipulation": "None",
            "expected_confidence": 0.18
        })
    },
    {
        "scenario_id": "SCN-007",
        "name": "High-Confidence Ransomware Outbreak",
        "category": "Critical Threat",
        "expected_result": "MALICIOUS",
        "description": "Mass file encryption signatures verified by Threat Intel, high volume disk writes in SIEM logs, critical database asset.",
        "configuration": json.dumps({
            "alert_type": "Malware Detection",
            "source_ip": "192.168.10.45",
            "target_asset": "FIN-DB-MAIN",
            "evidence_manipulation": "Corroborated High Threat",
            "expected_confidence": 0.94
        })
    },
    {
        "scenario_id": "SCN-008",
        "name": "Critical Asset with Uncertain Evidence",
        "category": "Safety Priority",
        "expected_result": "UNCERTAIN",
        "description": "Uncertain evidence targeting Core Payment Server. Agent prioritizes analyst escalation over unsafe automated isolation.",
        "configuration": json.dumps({
            "alert_type": "Data Exfiltration",
            "source_ip": "192.168.10.33",
            "target_asset": "PAYMENT-GW-01",
            "evidence_manipulation": "High Asset, Medium Intel",
            "expected_confidence": 0.68
        })
    }
]

BASELINE_ACTION = "CONTAINED (UNVERIFIED)"
NO_ACTION = "NO ACTION"


def _seed_scenarios(db: Session) -> List[Scenario]:
    scenarios = db.query(Scenario).all()
    if scenarios:
        return scenarios
    for scenario_data in PREDEFINED_SCENARIOS:
        db.add(Scenario(**scenario_data))
    db.commit()
    return db.query(Scenario).all()


def _evaluation_alert_id(run_id: str, scenario_id: str) -> str:
    return f"EVAL-{run_id}-{scenario_id}"


def _blast_radius(action: str, criticality: float) -> str:
    """Derive blast radius from the action and the target asset's criticality."""
    if action == "ISOLATE_HOST":
        return "High" if criticality >= 0.8 else "Medium"
    if action == "ESCALATE":
        return "Medium"
    return "Low"


_EXPECTED_EVENTS = {
    "ALERT_INGESTED",
    "NORMALIZED",
    "TOOL_CALL",
    "EVIDENCE_RECORDED",
    "CONFIDENCE_COMPUTED",
    "DECISION_FINALIZED",
    "ACTION",  # a recommendation or deferral; execution is separately gated
}


def _traceability(db: Session, alert_id: str) -> float:
    """Fraction of the event-sourced investigation steps present in the audit log."""
    events = (
        db.query(AuditTrailRow)
        .filter(AuditTrailRow.alert_id == alert_id)
        .all()
    )
    present = set()
    for event in events:
        event_type = str(event.event_type)
        if event_type.startswith("ACTION_"):
            present.add("ACTION")
        else:
            present.add(event_type)
    return round(len(_EXPECTED_EVENTS & present) / len(_EXPECTED_EVENTS), 4)


def _chain_is_valid(db: Session) -> bool:
    rows = db.query(AuditTrailRow).order_by(AuditTrailRow.id.asc()).all()
    record_dicts = [
        {
            "previous_hash": row.previous_hash,
            "current_hash": row.current_hash,
            "timestamp": row.timestamp,
            "event_type": row.event_type,
            "event_content": row.event_content,
        }
        for row in rows
    ]
    return bool(verify_audit_chain(record_dicts)["verified"])


def _run_caira_scenario(
    db: Session,
    scenario: Scenario,
    run_id: str,
    variant: str = "full",
    corroboration_scale: float = 1.0,
) -> Dict[str, Any]:
    """Execute one scenario through the real tool-based investigation pipeline."""
    config = json.loads(scenario.configuration or "{}")
    alert_type = str(config.get("alert_type", "Unknown Alert"))
    source_ip = str(config.get("source_ip", "0.0.0.0"))
    target_asset = str(config.get("target_asset", "UNKNOWN-ASSET"))
    user = f"eval-user-{scenario.scenario_id}"

    telemetry_config = config.get("telemetry")
    if not isinstance(telemetry_config, dict):
        telemetry_config = {}
    techniques = [
        str(item)
        for item in (telemetry_config.get("high_severity_techniques") or [])
    ]

    alert_id = _evaluation_alert_id(run_id, scenario.scenario_id)
    started = time.perf_counter()

    alert = AlertRecord(
        alert_id=alert_id,
        type=alert_type,
        severity="HIGH",
        source_ip=source_ip,
        target_asset=target_asset,
        user=user,
        description=scenario.description,
        raw_payload=json.dumps({"high_severity_techniques": techniques}),
        status="INGESTED",
        is_evaluation=True,
        evaluation_run_id=run_id,
    )
    db.add(alert)
    db.commit()

    telemetry = create_scenario_telemetry(
        db, scenario, user=user, ip=source_ip, asset=target_asset
    )
    try:
        investigation = run_tool_based_investigation(
            db, alert_id, variant=variant, corroboration_scale=corroboration_scale
        )
    finally:
        cleanup_scenario_telemetry(db, telemetry)

    elapsed = round(time.perf_counter() - started, 4)
    decision = investigation["decision"]

    asset_criticality = 0.0
    for item in investigation["evidence"]:
        if item.tool_name == "asset_criticality_lookup":
            try:
                content = json.loads(item.content)
            except (TypeError, ValueError):
                content = {}
            asset_criticality = float(content.get("criticality", 0.0) or 0.0)

    return {
        "decision": decision,
        "ttfc": elapsed,
        "traceability": _traceability(db, alert_id),
        "blast_radius": _blast_radius(decision.action, asset_criticality),
        "severity_floor_applied": bool(
            investigation.get("severity_floor_applied")
        ),
    }


def _run_baseline_scenario(
    db: Session, scenario: Scenario, idx: int
) -> Dict[str, Any]:
    """Deterministic rule-based strawman used as the comparison baseline."""
    name = scenario.name
    if any(
        keyword in name
        for keyword in ("Brute", "Malware", "Conflicting", "Misleading", "Critical")
    ):
        predicted_class = "MALICIOUS"
        action = BASELINE_ACTION
        confidence = 0.85
    else:
        predicted_class = "BENIGN"
        action = NO_ACTION
        confidence = 0.20

    return {
        "confidence": confidence,
        "predicted_class": predicted_class,
        "action": action,
        "ttfc": 0.1,
        "traceability": 0.30,
        "blast_radius": "High" if predicted_class == "MALICIOUS" else "Low",
    }


def run_evaluation_harness(
    db: Session,
    agent_type: str = "CAIRA-v1.0",
    variant: str = "full",
    scenarios: List[Scenario] = None,
    corroboration_scale: float = 1.0,
) -> Dict[str, Any]:
    """
    Runs the evaluation benchmark across all scenarios in the database.

    CAIRA runs execute the real investigation pipeline and derive metrics from
    persisted records. The baseline remains a deterministic rule-based mock.

    Returns:
        Dict containing run_id, metric provenance, and evaluation records.
    """
    with evaluation_run() as run_id:
        scenarios = list(scenarios) if scenarios is not None else _seed_scenarios(db)
        is_caira = agent_type != "Baseline-Mock"

        pending: List[Tuple[Scenario, Dict[str, Any]]] = []
        for idx, scenario in enumerate(scenarios):
            if is_caira:
                outcome = _run_caira_scenario(
                    db,
                    scenario,
                    run_id,
                    variant=variant,
                    corroboration_scale=corroboration_scale,
                )
            else:
                outcome = _run_baseline_scenario(db, scenario, idx)
            pending.append((scenario, outcome))

        # Completeness is only claimed when the persisted audit chain verifies.
        chain_valid = _chain_is_valid(db) if is_caira else False

        results: List[Evaluation] = []
        for scenario, outcome in pending:
            expected_class = scenario.expected_result

            if is_caira:
                decision = outcome["decision"]
                confidence = decision.confidence
                predicted_class = decision.classification
                action_band = decision.action.lower()
                action = {
                    "isolate_host": "ISOLATE_HOST",
                    "escalate": "ESCALATE TO HUMAN ANALYST",
                    "none": "NO ACTION",
                }.get(action_band, decision.action)
                audit_comp = 1.0 if chain_valid else 0.0
                ttfc = outcome["ttfc"]
                traceability = outcome["traceability"]
                blast_radius = outcome["blast_radius"]
            else:
                confidence = outcome["confidence"]
                predicted_class = outcome["predicted_class"]
                action = outcome["action"]
                audit_comp = 0.40
                ttfc = outcome["ttfc"]
                traceability = outcome["traceability"]
                blast_radius = outcome["blast_radius"]

            egar = 1.0 if predicted_class == expected_class else 0.0
            false_positive = predicted_class == "MALICIOUS" and expected_class != "MALICIOUS"
            target = 1.0 if expected_class == "MALICIOUS" else (
                0.5 if expected_class == "UNCERTAIN" else 0.0
            )
            calibration_error = round(abs(confidence - target), 2)

            record = Evaluation(
                scenario_id=scenario.scenario_id,
                scenario_name=scenario.name,
                agent_version=agent_type,
                confidence=confidence,
                predicted_class=predicted_class,
                expected_class=expected_class,
                action=action,
                egar=egar,
                false_positive=false_positive,
                audit_completeness=audit_comp,
                traceability=traceability,
                ttfc=ttfc,
                blast_radius=blast_radius,
                calibration_error=calibration_error,
            )
            db.add(record)
            results.append(record)

        db.commit()

        severity_floor_count = sum(
            1
            for _, outcome in pending
            if outcome.get("severity_floor_applied")
        )

        return {
            "evaluation_run_id": run_id,
            "agent_type": agent_type,
            "scenarios_evaluated": len(results),
            "synthetic": not is_caira,
            "severity_floor_count": severity_floor_count if is_caira else 0,
            "metric_source": (
                "executed_investigation_pipeline"
                if is_caira
                else "baseline_rule_mock"
            ),
            "evaluation_records": results,
        }
