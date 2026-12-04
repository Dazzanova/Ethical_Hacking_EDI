import json
from datetime import datetime, timezone
from typing import Dict, Any, Tuple
from sqlalchemy.orm import Session
from app.models.domain import LogEntry, ThreatIntelRecord, AssetRecord
from app.schemas.schemas import EvidenceItem


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _with_provenance(content: Dict[str, Any], **provenance: Any) -> Dict[str, Any]:
    """Keep provenance inside the persisted evidence content as well as the model."""
    merged = dict(content)
    merged.update(provenance)
    return merged


def log_lookup(db: Session, user: str) -> EvidenceItem:
    """
    Real SQLite-backed log lookup. Queries LogEntry for the given user.
    trust_tier = "corroborated", raw_strength derived from whether suspicious events were found.
    """
    source_id = f"endpoint_logs:{user}"
    observed_at = _now()
    entries = db.query(LogEntry).filter(LogEntry.user == user).all()
    if not entries:
        content = _with_provenance(
            {"user": user, "note": "no record found"},
            source_id=source_id,
            independence_group="endpoint_logs",
            reliability=0.9,
            signal="unknown",
            observed_at=observed_at,
        )
        return EvidenceItem(
            source_tool="log_lookup",
            trust_tier="corroborated",
            content=content,
            raw_strength=0.0,
            source_id=source_id,
            independence_group="endpoint_logs",
            reliability=0.9,
            signal="unknown",
            observed_at=observed_at,
        )

    suspicious_keywords = ["failed_auth", "brute_force", "malware", "powershell", "exfiltration", "dns_tunnel"]
    suspicious = [e for e in entries if any(k in e.event.lower() for k in suspicious_keywords)]
    benign = [e for e in entries if e not in suspicious]

    if suspicious:
        raw_strength = min(1.0, 0.5 + 0.1 * len(suspicious))
        content = {
            "user": user,
            "suspicious_events": [e.event for e in suspicious],
            "benign_events": [e.event for e in benign],
            "note": "suspicious activity found in logs",
        }
        signal = "malicious"
    else:
        raw_strength = 0.1
        content = {
            "user": user,
            "suspicious_events": [],
            "benign_events": [e.event for e in benign],
            "note": "no suspicious activity found in logs",
        }
        signal = "benign"

    content = _with_provenance(
        content,
        source_id=source_id,
        independence_group="endpoint_logs",
        reliability=0.9,
        signal=signal,
        observed_at=observed_at,
    )

    return EvidenceItem(
        source_tool="log_lookup",
        trust_tier="corroborated",
        content=content,
        raw_strength=raw_strength,
        source_id=source_id,
        independence_group="endpoint_logs",
        reliability=0.9,
        signal=signal,
        observed_at=observed_at,
    )


def threat_intel_lookup(db: Session, ip: str) -> EvidenceItem:
    """
    Real SQLite-backed threat intel lookup. Queries ThreatIntelRecord for the given ip.
    trust_tier = "verified", raw_strength = the stored confidence value.
    """
    source_id = f"threat_intel:{ip}"
    observed_at = _now()
    record = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.ip == ip).first()
    if not record:
        content = _with_provenance(
            {"ip": ip, "note": "no record found"},
            source_id=source_id,
            independence_group="threat_intel",
            reliability=0.9,
            signal="unknown",
            observed_at=observed_at,
        )
        return EvidenceItem(
            source_tool="threat_intel_lookup",
            trust_tier="verified",
            content=content,
            raw_strength=0.0,
            source_id=source_id,
            independence_group="threat_intel",
            reliability=0.9,
            signal="unknown",
            observed_at=observed_at,
        )

    signal = "malicious" if record.malicious else "benign"
    content = _with_provenance(
        {
            "ip": ip,
            "malicious": record.malicious,
            "confidence": record.confidence,
        },
        source_id=source_id,
        independence_group="threat_intel",
        reliability=0.9,
        signal=signal,
        observed_at=observed_at,
    )

    return EvidenceItem(
        source_tool="threat_intel_lookup",
        trust_tier="verified",
        content=content,
        raw_strength=record.confidence,
        source_id=source_id,
        independence_group="threat_intel",
        reliability=0.9,
        signal=signal,
        observed_at=observed_at,
    )


def asset_criticality_lookup(db: Session, user_or_asset: str) -> EvidenceItem:
    """
    Real SQLite-backed asset criticality lookup. Queries AssetRecord.
    trust_tier = "untrusted", raw_strength = the stored criticality value.
    """
    source_id = f"asset_inventory:{user_or_asset}"
    observed_at = _now()
    record = db.query(AssetRecord).filter(AssetRecord.user_or_asset == user_or_asset).first()
    if not record:
        content = _with_provenance(
            {"user_or_asset": user_or_asset, "note": "no record found"},
            source_id=source_id,
            independence_group="asset_inventory",
            reliability=0.7,
            signal="neutral",
            observed_at=observed_at,
        )
        return EvidenceItem(
            source_tool="asset_criticality_lookup",
            trust_tier="untrusted",
            content=content,
            raw_strength=0.0,
            source_id=source_id,
            independence_group="asset_inventory",
            reliability=0.7,
            signal="neutral",
            observed_at=observed_at,
        )

    content = _with_provenance(
        {
            "user_or_asset": user_or_asset,
            "role": record.role,
            "criticality": record.criticality,
        },
        source_id=source_id,
        independence_group="asset_inventory",
        reliability=0.7,
        signal="neutral",
        observed_at=observed_at,
    )

    return EvidenceItem(
        source_tool="asset_criticality_lookup",
        trust_tier="untrusted",
        content=content,
        raw_strength=record.criticality,
        source_id=source_id,
        independence_group="asset_inventory",
        reliability=0.7,
        signal="neutral",
        observed_at=observed_at,
    )
