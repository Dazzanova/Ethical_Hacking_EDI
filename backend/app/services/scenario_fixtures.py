"""
Scenario telemetry fixtures for the evaluation harness.

Each scenario declares an ``evidence_manipulation`` profile. This module turns
that profile into rows in the real telemetry tables (log_entries,
threat_intel_records, asset_records) so the evaluation runs the actual tool
implementations instead of inventing confidence values.
"""

import json
from dataclasses import dataclass
from typing import List

from sqlalchemy.orm import Session

from app.models.domain import AssetRecord, LogEntry, Scenario, ThreatIntelRecord

MALICIOUS_ALERT_TYPES = ("brute", "malware", "ransomware", "exfiltration")


@dataclass
class TelemetryPlan:
    suspicious_events: int
    intel_present: bool
    intel_malicious: bool
    intel_confidence: float
    asset_criticality: float
    asset_role: str


def plan_for_config(config: dict) -> TelemetryPlan:
    """Map a scenario's evidence manipulation to deterministic telemetry."""
    manipulation = str(config.get("evidence_manipulation", "None"))
    alert_type = str(config.get("alert_type", "")).lower()

    if "single high intel" in manipulation.lower():
        return TelemetryPlan(0, True, True, 0.90, 0.30, "standard")
    if "conflicting" in manipulation.lower():
        # Strong malicious logs versus strong benign threat intel: a real conflict.
        return TelemetryPlan(4, True, False, 0.85, 0.95, "critical")
    if "untrusted" in manipulation.lower():
        return TelemetryPlan(0, True, False, 0.05, 0.20, "standard")
    if "missing" in manipulation.lower():
        return TelemetryPlan(5, False, False, 0.0, 0.80, "production")
    if "corroborated" in manipulation.lower():
        return TelemetryPlan(5, True, True, 0.97, 0.95, "critical")
    if "high asset" in manipulation.lower():
        return TelemetryPlan(3, True, True, 0.60, 0.95, "critical")

    # "None" — behaviour follows the alert type.
    if any(keyword in alert_type for keyword in MALICIOUS_ALERT_TYPES):
        return TelemetryPlan(5, True, True, 0.95, 0.90, "critical")
    return TelemetryPlan(0, True, False, 0.05, 0.20, "standard")


def plan_for_scenario(scenario: Scenario) -> TelemetryPlan:
    return plan_for_config(json.loads(scenario.configuration or "{}"))


def create_scenario_telemetry(
    db: Session, scenario: Scenario, user: str, ip: str, asset: str
) -> List[object]:
    """Create the telemetry rows a scenario needs. Returns them for cleanup."""
    plan = plan_for_scenario(scenario)
    created: List[object] = []

    for _ in range(plan.suspicious_events):
        entry = LogEntry(user=user, event="failed_auth")
        db.add(entry)
        created.append(entry)

    benign = LogEntry(user=user, event="login_success")
    db.add(benign)
    created.append(benign)

    if plan.intel_present:
        intel = ThreatIntelRecord(
            ip=ip,
            malicious=plan.intel_malicious,
            confidence=plan.intel_confidence,
        )
        db.add(intel)
        created.append(intel)

    asset_record = AssetRecord(
        user_or_asset=asset,
        role=plan.asset_role,
        criticality=plan.asset_criticality,
    )
    db.add(asset_record)
    created.append(asset_record)

    db.commit()
    return created


def cleanup_scenario_telemetry(db: Session, created: List[object]) -> None:
    """Remove fixture rows after the investigation has consumed them."""
    for obj in created:
        db.delete(obj)
    db.commit()
