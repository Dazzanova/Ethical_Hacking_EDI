"""
Scenario telemetry fixtures for the evaluation harness.

Each scenario declares an ``evidence_manipulation`` profile. This module turns
that profile into rows in the real telemetry tables (log_entries,
threat_intel_records, asset_records) so the evaluation runs the actual tool
implementations instead of inventing confidence values.

The demo seed also writes telemetry rows, and the tools read the first matching
row for an IP or asset. To keep a scenario authoritative, an existing row is
updated for the duration of the investigation and restored during cleanup
rather than shadowed by the seeded value.
"""

import json
from dataclasses import dataclass, field
from typing import Any, List, Tuple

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


@dataclass
class ScenarioTelemetry:
    """Rows created by a fixture plus prior values it temporarily overwrote."""

    created: List[Any] = field(default_factory=list)
    restore: List[Tuple[Any, dict]] = field(default_factory=list)
    deleted_intel: List[dict] = field(default_factory=list)


def plan_for_explicit_telemetry(telemetry: dict) -> TelemetryPlan:
    """Build a plan from explicit telemetry fields.

    New catalog scenarios declare the exact telemetry they intend. This keeps
    the scenario independent of the named manipulation profiles and makes the
    factorial grid auditable. Unknown/missing fields fall back to safe values.
    """
    state = str(telemetry.get("intel_state", "absent")).lower()
    if state not in {"absent", "benign", "malicious"}:
        raise ValueError(f"Unknown intel_state: {state!r}")
    return TelemetryPlan(
        suspicious_events=max(0, int(telemetry.get("suspicious_events", 0))),
        intel_present=state != "absent",
        intel_malicious=state == "malicious",
        intel_confidence=float(telemetry.get("intel_confidence", 0.0) or 0.0),
        asset_criticality=float(telemetry.get("asset_criticality", 0.2) or 0.0),
        asset_role=str(telemetry.get("asset_role", "standard")),
    )


def plan_for_config(config: dict) -> TelemetryPlan:
    """Map a scenario's evidence manipulation to deterministic telemetry."""
    if isinstance(config.get("telemetry"), dict):
        return plan_for_explicit_telemetry(config["telemetry"])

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


def _apply_intel(
    db: Session, telemetry: ScenarioTelemetry, ip: str, plan: TelemetryPlan
) -> None:
    existing = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.ip == ip).first()

    if not plan.intel_present:
        # "No intel" must mean the tool sees nothing, even when the demo seed
        # already inserted a record for this IP.
        if existing is not None:
            telemetry.deleted_intel.append(
                {
                    "ip": existing.ip,
                    "malicious": existing.malicious,
                    "confidence": existing.confidence,
                }
            )
            db.delete(existing)
        return

    if existing is not None:
        telemetry.restore.append(
            (
                existing,
                {
                    "malicious": existing.malicious,
                    "confidence": existing.confidence,
                },
            )
        )
        existing.malicious = plan.intel_malicious
        existing.confidence = plan.intel_confidence
        return

    intel = ThreatIntelRecord(
        ip=ip,
        malicious=plan.intel_malicious,
        confidence=plan.intel_confidence,
    )
    db.add(intel)
    telemetry.created.append(intel)


def _apply_asset(
    db: Session, telemetry: ScenarioTelemetry, asset: str, plan: TelemetryPlan
) -> None:
    existing = db.query(AssetRecord).filter(AssetRecord.user_or_asset == asset).first()
    if existing is not None:
        telemetry.restore.append(
            (
                existing,
                {"role": existing.role, "criticality": existing.criticality},
            )
        )
        existing.role = plan.asset_role
        existing.criticality = plan.asset_criticality
        return

    asset_record = AssetRecord(
        user_or_asset=asset,
        role=plan.asset_role,
        criticality=plan.asset_criticality,
    )
    db.add(asset_record)
    telemetry.created.append(asset_record)


def create_scenario_telemetry(
    db: Session, scenario: Scenario, user: str, ip: str, asset: str
) -> ScenarioTelemetry:
    """Create or override the telemetry a scenario needs, remembering prior state."""
    plan = plan_for_scenario(scenario)
    telemetry = ScenarioTelemetry()

    for _ in range(plan.suspicious_events):
        entry = LogEntry(user=user, event="failed_auth")
        db.add(entry)
        telemetry.created.append(entry)

    benign = LogEntry(user=user, event="login_success")
    db.add(benign)
    telemetry.created.append(benign)

    if plan.intel_present:
        _apply_intel(db, telemetry, ip, plan)
    else:
        _apply_intel(db, telemetry, ip, plan)
    _apply_asset(db, telemetry, asset, plan)

    db.commit()
    return telemetry


def cleanup_scenario_telemetry(db: Session, telemetry: ScenarioTelemetry) -> None:
    """Restore overwritten rows and remove fixture rows after the investigation."""
    for obj, values in telemetry.restore:
        for name, value in values.items():
            setattr(obj, name, value)
    for obj in telemetry.created:
        db.delete(obj)
    db.flush()
    for intel in telemetry.deleted_intel:
        db.add(ThreatIntelRecord(**intel))
    db.commit()
