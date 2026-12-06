"""
Incident correlation.

A SOC investigates incidents, not isolated alerts. Alerts that share an entity
(user, asset, or source IP) inside a rolling time window are linked to one
incident, which is what the Tier-2 queue and action policy operate on.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.domain import AlertRecord, Incident, IncidentAlert

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _parse(timestamp: Optional[str]) -> datetime:
    if timestamp:
        try:
            parsed = datetime.fromisoformat(timestamp)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _shares_entity(alert: AlertRecord, other: AlertRecord) -> bool:
    if alert.source_ip and alert.source_ip == other.source_ip:
        return True
    if alert.target_asset and alert.target_asset == other.target_asset:
        return True
    if alert.user and alert.user != "system" and alert.user == other.user:
        return True
    return False


def _link(db: Session, incident: Incident, alert: AlertRecord) -> None:
    existing = (
        db.query(IncidentAlert)
        .filter(IncidentAlert.alert_id == alert.alert_id)
        .first()
    )
    if existing:
        return
    db.add(
        IncidentAlert(
            incident_id=incident.incident_id,
            alert_id=alert.alert_id,
        )
    )
    incident.alert_count = (incident.alert_count or 0) + 1


def correlate_alert(
    db: Session, alert: AlertRecord, window_minutes: int = 60
) -> Incident:
    """Link an alert to a matching open incident, or create a new one."""
    now = _parse(alert.timestamp)
    cutoff = now - timedelta(minutes=window_minutes)

    open_incidents: List[Incident] = (
        db.query(Incident).filter(Incident.status == "OPEN").all()
    )
    for incident in open_incidents:
        if _parse(incident.last_seen) < cutoff:
            continue
        links = (
            db.query(IncidentAlert)
            .filter(IncidentAlert.incident_id == incident.incident_id)
            .all()
        )
        alert_ids = [link.alert_id for link in links]
        if alert.alert_id in alert_ids:
            return incident
        if not alert_ids:
            continue
        linked_alerts = (
            db.query(AlertRecord)
            .filter(AlertRecord.alert_id.in_(alert_ids))
            .all()
        )
        if any(_shares_entity(alert, other) for other in linked_alerts):
            _link(db, incident, alert)
            incident.last_seen = now.isoformat()
            if _SEVERITY_RANK.get(alert.severity, 0) > _SEVERITY_RANK.get(
                incident.severity, 0
            ):
                incident.severity = alert.severity
            db.commit()
            db.refresh(incident)
            return incident

    incident = Incident(
        incident_id=f"INC-{now.strftime('%Y%m%d')}-{uuid4().hex[:6].upper()}",
        title=f"{alert.type} involving {alert.target_asset}",
        entity_key=f"asset:{alert.target_asset}",
        severity=alert.severity,
        status="OPEN",
        first_seen=now.isoformat(),
        last_seen=now.isoformat(),
        alert_count=0,
    )
    db.add(incident)
    db.flush()
    _link(db, incident, alert)
    db.commit()
    db.refresh(incident)
    return incident


def list_incidents(db: Session) -> List[Incident]:
    return db.query(Incident).order_by(Incident.last_seen.desc()).all()


def incident_alerts(db: Session, incident_id: str) -> List[str]:
    links = (
        db.query(IncidentAlert)
        .filter(IncidentAlert.incident_id == incident_id)
        .all()
    )
    return [link.alert_id for link in links]
