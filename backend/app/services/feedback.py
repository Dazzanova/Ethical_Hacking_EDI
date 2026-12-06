"""
Analyst feedback and adaptive recalibration.

The "adaptive" claim becomes measurable here: an analyst resolves an escalated
alert with a verdict and rationale, that label is stored against the decision,
and a recalibration job searches for thresholds that improve agreement with the
accumulated labels.

Policy overrides are in-process (``set_policy_override``). Persisting a
recalibrated policy belongs with the migrations/config work in Phase 7.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.domain import AlertRecord, AnalystFeedback, DecisionRecord
from app.services.confidence_policy import (
    ConfidencePolicy,
    get_policy,
    set_policy_override,
)
from app.services.policy_store import save_policy_version

VALID_VERDICTS = {"MALICIOUS", "UNCERTAIN", "BENIGN"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _latest_decision(db: Session, alert_id: str) -> Optional[DecisionRecord]:
    return (
        db.query(DecisionRecord)
        .filter(DecisionRecord.alert_id == alert_id)
        .order_by(DecisionRecord.id.desc())
        .first()
    )


def _feedback_for(db: Session, alert_id: str) -> Optional[AnalystFeedback]:
    return (
        db.query(AnalystFeedback)
        .filter(AnalystFeedback.alert_id == alert_id)
        .order_by(AnalystFeedback.id.desc())
        .first()
    )


def tier2_queue(db: Session) -> List[Dict[str, Any]]:
    """Escalated (UNCERTAIN) operational decisions that still need a verdict."""
    decisions = (
        db.query(DecisionRecord)
        .filter(
            DecisionRecord.is_evaluation.is_(False),
            DecisionRecord.classification == "UNCERTAIN",
        )
        .order_by(DecisionRecord.id.desc())
        .all()
    )

    queue: List[Dict[str, Any]] = []
    for decision in decisions:
        feedback = _feedback_for(db, decision.alert_id)
        if feedback and feedback.status == "RESOLVED":
            continue
        alert = (
            db.query(AlertRecord)
            .filter(AlertRecord.alert_id == decision.alert_id)
            .first()
        )
        queue.append(
            {
                "alert_id": decision.alert_id,
                "decision_id": decision.id,
                "confidence": decision.confidence,
                "classification": decision.classification,
                "action": decision.action,
                "alert_type": alert.type if alert else None,
                "severity": alert.severity if alert else None,
                "target_asset": alert.target_asset if alert else None,
                "status": feedback.status if feedback else "OPEN",
                "claimed_by": feedback.claimed_by if feedback else None,
                "feedback_id": feedback.feedback_id if feedback else None,
            }
        )
    return queue


def claim_alert(db: Session, alert_id: str, analyst: str) -> AnalystFeedback:
    feedback = _feedback_for(db, alert_id)
    if feedback and feedback.status == "RESOLVED":
        raise ValueError(f"Alert {alert_id} already resolved")

    decision = _latest_decision(db, alert_id)
    if feedback is None:
        feedback = AnalystFeedback(
            feedback_id=f"FB-{uuid4().hex[:10].upper()}",
            alert_id=alert_id,
            decision_id=decision.id if decision else None,
            analyst=analyst,
            verdict="UNRESOLVED",
            rationale="",
            status="CLAIMED",
            claimed_by=analyst,
            claimed_at=_now(),
        )
        db.add(feedback)
    else:
        feedback.status = "CLAIMED"
        feedback.claimed_by = analyst
        feedback.claimed_at = _now()
    db.commit()
    db.refresh(feedback)
    return feedback


def resolve_alert(
    db: Session,
    alert_id: str,
    analyst: str,
    verdict: str,
    rationale: str,
) -> AnalystFeedback:
    verdict = str(verdict).upper()
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"verdict must be one of {sorted(VALID_VERDICTS)}")
    if not rationale or not rationale.strip():
        raise ValueError("rationale is required for a Tier-2 verdict")

    decision = _latest_decision(db, alert_id)
    feedback = _feedback_for(db, alert_id)
    if feedback is None:
        feedback = AnalystFeedback(
            feedback_id=f"FB-{uuid4().hex[:10].upper()}",
            alert_id=alert_id,
            decision_id=decision.id if decision else None,
            analyst=analyst,
            verdict=verdict,
            rationale=rationale.strip(),
        )
        db.add(feedback)

    feedback.analyst = analyst
    feedback.verdict = verdict
    feedback.rationale = rationale.strip()
    feedback.status = "RESOLVED"
    feedback.decision_id = decision.id if decision else feedback.decision_id
    feedback.resolved_at = _now()
    if not feedback.claimed_by:
        feedback.claimed_by = analyst
        feedback.claimed_at = _now()

    db.commit()
    db.refresh(feedback)
    return feedback


def list_feedback(db: Session) -> List[AnalystFeedback]:
    return db.query(AnalystFeedback).order_by(AnalystFeedback.id.desc()).all()


def _label_samples(db: Session) -> List[Dict[str, Any]]:
    rows = (
        db.query(AnalystFeedback)
        .filter(
            AnalystFeedback.status == "RESOLVED",
            AnalystFeedback.is_evaluation.is_(False),
            AnalystFeedback.verdict.in_(sorted(VALID_VERDICTS)),
        )
        .all()
    )
    samples = []
    for row in rows:
        decision = (
            db.query(DecisionRecord)
            .filter(DecisionRecord.id == row.decision_id)
            .first()
            if row.decision_id
            else _latest_decision(db, row.alert_id)
        )
        if not decision:
            continue
        samples.append(
            {
                "alert_id": row.alert_id,
                "confidence": decision.confidence,
                "label": row.verdict,
                "decision_classification": decision.classification,
            }
        )
    return samples


def _metrics(samples: List[Dict[str, Any]], policy: ConfidencePolicy) -> Dict[str, Any]:
    if not samples:
        return {"samples": 0, "accuracy": 0.0, "egar": 0.0, "false_positives": 0}
    correct = 0
    false_positives = 0
    for sample in samples:
        predicted = policy.band(sample["confidence"])
        if predicted == sample["label"]:
            correct += 1
        if predicted == "MALICIOUS" and sample["label"] != "MALICIOUS":
            false_positives += 1
    return {
        "samples": len(samples),
        "accuracy": round(correct / len(samples), 4),
        "egar": round(correct / len(samples), 4),
        "false_positives": false_positives,
    }


def recalibrate(
    db: Session,
    apply: bool = False,
    step: float = 0.05,
    actor: str = "system",
) -> Dict[str, Any]:
    """Search threshold pairs that best agree with resolved analyst verdicts."""
    samples = _label_samples(db)
    current = get_policy()
    before = _metrics(samples, current)

    if not samples:
        return {
            "policy_version": None,
            "samples": 0,
            "before": before,
            "after": before,
            "improvement": 0.0,
            "proposed": current.as_dict(),
            "applied": False,
            "reason": "No resolved analyst feedback yet.",
        }

    best_policy: Optional[ConfidencePolicy] = None
    best_score = -1.0
    best_gap = None

    steps = int(round(1.0 / step))
    for u_index in range(1, steps - 1):
        uncertain = round(u_index * step, 2)
        for m_index in range(u_index + 1, steps):
            malicious = round(m_index * step, 2)
            candidate = ConfidencePolicy(
                uncertain_threshold=uncertain,
                malicious_threshold=malicious,
                trust_weights=dict(current.trust_weights),
            )
            candidate_metrics = _metrics(samples, candidate)
            score = candidate_metrics["accuracy"]
            gap = abs(uncertain - current.uncertain_threshold) + abs(
                malicious - current.malicious_threshold
            )
            if score > best_score or (score == best_score and best_gap and gap < best_gap):
                best_score = score
                best_policy = candidate
                best_gap = gap

    best_policy = best_policy or current
    after = _metrics(samples, best_policy)
    improvement = round(after["accuracy"] - before["accuracy"], 4)
    policy_version = (
        f"POLICY-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        f"-{uuid4().hex[:4].upper()}"
    )

    if apply:
        row = save_policy_version(
            db,
            best_policy,
            samples=len(samples),
            before_accuracy=before["accuracy"],
            after_accuracy=after["accuracy"],
            improvement=improvement,
            applied=True,
            actor=actor,
            version=policy_version,
        )
        policy_version = row.version
        set_policy_override(best_policy)

    return {
        "policy_version": policy_version,
        "samples": len(samples),
        "before": before,
        "after": after,
        "improvement": improvement,
        "proposed": best_policy.as_dict(),
        "applied": bool(apply),
        "reason": (
            "Threshold search maximised agreement with resolved analyst verdicts."
        ),
    }
