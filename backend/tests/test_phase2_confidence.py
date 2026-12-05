"""
Phase 2 — calibrated, conflict-aware, provenance-bearing confidence.

These tests pin the behaviours the thesis claims: independent corroboration
raises confidence, contradictory strong evidence lowers it, duplicate evidence
does not count as corroboration, and a single policy controls thresholds.
"""

import json

from app.models.domain import AuditTrail, Evaluation, LogEntry, ThreatIntelRecord
from app.services.calibration import build_calibration_report
from app.services.decision import resolve_verdict, thresholds
from app.services.evidence_model import assess_evidence
from app.services.evaluator import run_evaluation_harness
from app.services.tools import log_lookup, threat_intel_lookup


def _item(group, signal, score=0.9, tier="VERIFIED", reliability=1.0):
    return {
        "trust_tier": tier,
        "evidence_score": score,
        "trust_weight": 1.0,
        "independence_group": group,
        "signal": signal,
        "reliability": reliability,
    }


def test_independent_corroboration_raises_confidence():
    single = assess_evidence([_item("endpoint_logs", "malicious")])
    corroborated = assess_evidence(
        [
            _item("endpoint_logs", "malicious"),
            _item("threat_intel", "malicious", score=0.95),
        ]
    )

    assert corroborated.confidence > single.confidence
    assert corroborated.corroboration_bonus > 0
    assert corroborated.independent_sources == 2


def test_duplicate_same_group_does_not_corroborate():
    duplicated = assess_evidence(
        [
            _item("endpoint_logs", "malicious"),
            _item("endpoint_logs", "malicious", score=0.95),
        ]
    )

    assert duplicated.independent_sources == 1
    assert duplicated.corroboration_bonus == 0


def test_conflicting_strong_evidence_lowers_confidence():
    agreeing = assess_evidence(
        [
            _item("endpoint_logs", "malicious"),
            _item("edr", "malicious"),
        ]
    )
    conflicting = assess_evidence(
        [
            _item("endpoint_logs", "malicious"),
            _item("edr", "malicious"),
            _item("threat_intel", "benign"),
        ]
    )

    assert conflicting.conflict_score > 0
    assert conflicting.conflicting_sources
    assert conflicting.confidence < agreeing.confidence


def test_policy_thresholds_drive_verdicts(monkeypatch):
    monkeypatch.setenv("CAIRA_UNCERTAIN_THRESHOLD", "0.70")
    monkeypatch.setenv("CAIRA_MALICIOUS_THRESHOLD", "0.90")

    assert thresholds()["uncertain_threshold"] == 0.70
    assert resolve_verdict(0.60) == "benign"
    assert resolve_verdict(0.75) == "uncertain"
    assert resolve_verdict(0.95) == "malicious"


def test_calibration_report_math(test_db):
    rows = [
        ("SCN-A", 0.9, "MALICIOUS"),
        ("SCN-B", 0.8, "BENIGN"),
        ("SCN-C", 0.2, "BENIGN"),
        ("SCN-D", 0.5, "UNCERTAIN"),
    ]
    for scenario_id, confidence, expected in rows:
        test_db.add(
            Evaluation(
                scenario_id=scenario_id,
                scenario_name=scenario_id,
                agent_version="CAIRA-v1.0",
                confidence=confidence,
                predicted_class="X",
                expected_class=expected,
                action="NONE",
                egar=0.0,
            )
        )
    test_db.commit()

    report = build_calibration_report(test_db, agent_version="CAIRA-v1.0")
    assert report["samples"] == 4
    assert len(report["reliability_bins"]) == 10
    assert 0.0 <= report["brier_score"] <= 1.0
    assert 0.0 <= report["expected_calibration_error"] <= 1.0

    expected_brier = (
        (0.9 - 1.0) ** 2
        + (0.8 - 0.0) ** 2
        + (0.2 - 0.0) ** 2
        + (0.5 - 0.5) ** 2
    ) / 4
    assert abs(report["brier_score"] - expected_brier) < 1e-4


def test_tools_carry_provenance(test_db):
    test_db.add(LogEntry(user="alice", event="failed_auth"))
    test_db.add(ThreatIntelRecord(ip="10.1.1.1", malicious=True, confidence=0.9))
    test_db.commit()

    log_evidence = log_lookup(test_db, "alice")
    intel_evidence = threat_intel_lookup(test_db, "10.1.1.1")

    assert log_evidence.independence_group == "endpoint_logs"
    assert log_evidence.reliability == 0.9
    assert log_evidence.signal == "malicious"
    assert intel_evidence.independence_group == "threat_intel"
    assert intel_evidence.signal == "malicious"
    assert log_evidence.content["source_id"].startswith("endpoint_logs:")


def test_evaluation_is_not_shadowed_by_demo_seed(test_db):
    """Scenario fixtures must override seeded telemetry, not lose to it.

    The app seeds demo alerts on startup, and the tools read the first row for
    an IP or asset. Without the fixture override, SCN-003's benign threat intel
    is masked by the seeded malicious record and the scenario is misclassified.
    """
    from app.services.seeder import seed_database

    seed_database(test_db)
    missing_ip = "10.0.4.12"
    before_missing = (
        test_db.query(ThreatIntelRecord)
        .filter(ThreatIntelRecord.ip == missing_ip)
        .first()
    )
    assert before_missing is not None

    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    by_id = {row.scenario_id: row for row in results["evaluation_records"]}

    assert by_id["SCN-002"].predicted_class == "UNCERTAIN"
    assert by_id["SCN-003"].predicted_class == "UNCERTAIN"
    assert by_id["SCN-005"].predicted_class == "UNCERTAIN"
    assert by_id["SCN-008"].predicted_class == "UNCERTAIN"
    assert all(row.egar == 1.0 for row in results["evaluation_records"])

    # The seeded record is restored after the fixture is cleaned up.
    restored = (
        test_db.query(ThreatIntelRecord)
        .filter(ThreatIntelRecord.ip == "192.168.10.15")
        .first()
    )
    assert restored.malicious is True
    assert restored.confidence == 0.8

    restored_missing = (
        test_db.query(ThreatIntelRecord)
        .filter(ThreatIntelRecord.ip == missing_ip)
        .first()
    )
    assert restored_missing is not None
    assert restored_missing.malicious == before_missing.malicious
    assert restored_missing.confidence == before_missing.confidence


def test_evaluation_records_capture_conflict(test_db):
    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    run_id = results["evaluation_run_id"]

    audits = (
        test_db.query(AuditTrail)
        .filter(AuditTrail.evaluation_run_id == run_id)
        .all()
    )
    conflict_scores = []
    for row in audits:
        try:
            payload = json.loads(row.event_content)
        except (TypeError, ValueError):
            continue
        if "conflict_score" in payload:
            conflict_scores.append(payload["conflict_score"])

    assert conflict_scores, "decision audit events should record conflict metadata"
    assert max(conflict_scores) > 0, "the conflicting scenario should report a conflict"
