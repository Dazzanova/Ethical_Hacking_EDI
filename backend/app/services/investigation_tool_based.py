"""
Deterministic, LLM-free investigation that runs the real tools.

The production path (``run_investigation_pipeline_integrated``) delegates tool
selection to an LLM. The evaluation harness needs the same persistence and
decision semantics without non-deterministic model calls, so this module calls
all three tools directly, computes trust-weighted confidence, and writes the
full provenance chain through ``InvestigationTransaction``.

It is used only by the evaluation harness; it is not exposed by the API.
"""

import json
import time
from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.models.domain import AlertRecord
from app.services.ablation import DEFAULT_ARM, get_arm
from app.services.decision import (
    resolve_action_for_classification,
    resolve_verdict,
)
from app.services.decision_policy import apply_severity_floor, techniques_from_payload
from app.services.guardrails import screen_alert
from app.services.evidence_model import assess_evidence
from app.services.investigation_transactions import InvestigationTransaction
from app.services.tools import (
    asset_criticality_lookup,
    log_lookup,
    threat_intel_lookup,
)

def _invoke_tools(
    db: Session, alert: AlertRecord
) -> List[Tuple[Any, str, float]]:
    calls = (
        (log_lookup, alert.user),
        (threat_intel_lookup, alert.source_ip),
        (asset_criticality_lookup, alert.target_asset),
    )
    invocations = []
    for tool_fn, argument in calls:
        started = time.perf_counter()
        evidence_item = tool_fn(db, argument)
        elapsed_ms = (time.perf_counter() - started) * 1000
        invocations.append((evidence_item, argument, round(elapsed_ms, 4)))
    return invocations


def run_tool_based_investigation(
    db: Session,
    alert_id: str,
    scoring_method: str = "WEIGHTED_TRUST",
    variant: str = DEFAULT_ARM,
    corroboration_scale: float = 1.0,
) -> Dict[str, Any]:
    """Run the three real tools and persist the complete provenance chain.

    ``variant`` selects an ablation arm from ``app.services.ablation``. The
    default reproduces production behaviour exactly.
    """
    alert = db.query(AlertRecord).filter(AlertRecord.alert_id == alert_id).first()
    if not alert:
        raise ValueError(f"Alert {alert_id} not found")

    arm = get_arm(variant)
    policy = arm.policy_factory()

    with InvestigationTransaction(db, alert_id) as tx:
        screen = screen_alert(alert)
        tx.record_event(
            event_type="ALERT_INGESTED",
            reasoning_step="Alert accepted by the investigation pipeline.",
            event_content={
                "alert_type": alert.type,
                "severity": alert.severity,
                "source_ip": alert.source_ip,
                "target_asset": alert.target_asset,
                **screen.as_event_content(),
            },
        )
        tx.record_event(
            event_type="NORMALIZED",
            reasoning_step="Alert normalized into the investigation schema.",
            event_content={"user": alert.user, "status": "INVESTIGATING"},
        )

        invocations = _invoke_tools(db, alert)
        evidence_log = [item for item, _, _ in invocations]

        for evidence_item, argument, elapsed_ms in invocations:
            tx.record_tool_call(
                tool_name=evidence_item.source_tool,
                input_query=f"{evidence_item.source_tool}:{argument}",
                output_result=json.dumps(evidence_item.content),
                execution_time_ms=elapsed_ms,
            )
            tx.record_event(
                event_type="TOOL_CALL",
                reasoning_step=f"Executed {evidence_item.source_tool}.",
                event_content={
                    "tool_name": evidence_item.source_tool,
                    "input": argument,
                    "execution_time_ms": elapsed_ms,
                    "source_id": evidence_item.source_id,
                },
                actor="agent",
            )

        evidence_payload = []
        for idx, (evidence_item, _, _) in enumerate(invocations, start=1):
            tier = str(evidence_item.trust_tier).upper()
            evidence_payload.append(
                {
                    "evidence_id": f"EV-{alert_id}-{idx}",
                    "tool_name": evidence_item.source_tool,
                    "evidence_type": "TOOL_LOOKUP",
                    "content": evidence_item.content,
                    "evidence_score": float(evidence_item.raw_strength),
                    "trust_tier": tier,
                    "trust_weight": policy.trust_weight(tier),
                    "reason": (
                        f"Evidence from {evidence_item.source_tool} "
                        f"(group={evidence_item.independence_group}, "
                        f"signal={evidence_item.signal})"
                    ),
                    "raw_strength": float(evidence_item.raw_strength),
                    "cited": True,
                }
            )

        evidence_records = tx.record_evidence(evidence_payload)
        for record in evidence_records:
            tx.record_event(
                event_type="EVIDENCE_RECORDED",
                reasoning_step=f"Recorded evidence {record.evidence_id}.",
                event_content={
                    "evidence_id": record.evidence_id,
                    "tool_name": record.tool_name,
                    "trust_tier": record.trust_tier,
                    "raw_strength": record.raw_strength,
                },
                actor="agent",
            )

        assessment = assess_evidence(
            evidence_log,
            policy,
            enable_corroboration=arm.enable_corroboration,
            enable_conflict=arm.enable_conflict,
            corroboration_scale=(
                corroboration_scale if arm.enable_corroboration else 0.0
            ),
        )
        confidence = assessment.confidence
        techniques = techniques_from_payload(alert.raw_payload)
        raw_classification = resolve_verdict(confidence, policy).upper()
        classification = apply_severity_floor(raw_classification, techniques, policy)
        floor_applied = classification != raw_classification
        action = resolve_action_for_classification(classification).upper()

        if floor_applied:
            tx.record_event(
                event_type="SEVERITY_FLOOR_APPLIED",
                reasoning_step=(
                    "High-severity endpoint technique present; upgraded "
                    "BENIGN to UNCERTAIN. Automatic containment still "
                    "requires intel-corroborated MALICIOUS confidence."
                ),
                event_content={
                    "raw_classification": raw_classification,
                    "classification": classification,
                    "techniques": techniques,
                    "confidence": confidence,
                },
                actor="policy",
            )

        tx.record_event(
            event_type="CONFIDENCE_COMPUTED",
            reasoning_step="Computed reliability-weighted confidence.",
            event_content={
                "confidence": confidence,
                "classification": classification,
                "raw_classification": raw_classification,
                "severity_floor_applied": floor_applied,
                "conflict_score": assessment.conflict_score,
                "corroboration_bonus": assessment.corroboration_bonus,
                "independent_sources": assessment.independent_sources,
            },
            actor="agent",
        )

        cited_ids = [record.evidence_id for record in evidence_records]
        decision = tx.record_decision(
            confidence=confidence,
            llm_reported_confidence=confidence,
            classification=classification,
            action=action,
            scoring_method=scoring_method,
            decision_reason=(
                f"Deterministic tool-based investigation for {alert_id}: "
                f"computed confidence {confidence:.4f} from {len(evidence_records)} evidence items "
                f"(conflict={assessment.conflict_score:.4f}, "
                f"corroboration={assessment.corroboration_bonus:+.4f}, "
                f"independent_sources={assessment.independent_sources})."
                + (
                    f" Severity floor applied: {raw_classification} -> "
                    f"{classification} for techniques {techniques}."
                    if floor_applied
                    else ""
                )
            ),
            cited_evidence=cited_ids,
        )

        audit = tx.record_audit(
            event_type="DECISION_FINALIZED",
            reasoning_step=decision.decision_reason,
            event_content={
                "decision_id": decision.id,
                "confidence": confidence,
                "classification": classification,
                "raw_classification": raw_classification,
                "severity_floor_applied": floor_applied,
                "action": action,
                "cited_evidence": cited_ids,
                "evidence_count": len(evidence_records),
                "tool_count": len(invocations),
                "conflict_score": assessment.conflict_score,
                "corroboration_bonus": assessment.corroboration_bonus,
                "independent_sources": assessment.independent_sources,
                "conflicting_sources": assessment.conflicting_sources,
            },
        )

        tx.record_event(
            event_type=(
                "ACTION_RECOMMENDED" if action != "NONE" else "ACTION_DEFERRED"
            ),
            reasoning_step=(
                "A gated containment action is recommended; no adapter was dispatched."
                if action != "NONE"
                else "No automated action; alert remains monitored."
            ),
            event_content={"action": action, "dispatched": False},
            actor="agent",
        )

        tx.commit()

    # A severe technique that lands in the uncertain band becomes a human
    # containment candidate. Candidate creation never changes the decision and
    # never contains anything by itself.
    try:
        from app.services.containment_candidates import maybe_create_candidate

        maybe_create_candidate(db, alert, decision, techniques)
    except Exception:
        db.rollback()

    return {
        "confidence": confidence,
        "classification": classification,
        "raw_classification": raw_classification,
        "severity_floor_applied": floor_applied,
        "action": action,
        "decision": decision,
        "evidence": evidence_records,
        "audit": audit,
        "assessment": assessment.as_dict(),
        "provenance": tx.get_provenance_chain(),
    }
