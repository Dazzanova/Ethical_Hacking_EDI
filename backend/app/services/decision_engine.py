from typing import Dict, Any, List
from app.services.decision_policy import (
    apply_severity_floor,
    classify_confidence,
    get_action_for_classification,
    get_decision_reason,
    is_containment_authorized
)


def evaluate_decision(confidence_data: Dict[str, Any], alert: Dict[str, Any], evidence_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Evaluates evidence confidence against centralized decision thresholds.
    All containment actions are SIMULATED only.
    
    Uses DecisionPolicy for all classification and action logic.
    """
    confidence = confidence_data["confidence"]
    alert_type = alert.get("type", "Alert")
    target_asset = alert.get("target_asset", "Asset")
    source_ip = alert.get("source_ip", "0.0.0.0")

    # Count evidence by trust tier
    verified_count = sum(1 for e in evidence_list if e.get("trust_tier") == "VERIFIED")
    corroborated_count = sum(1 for e in evidence_list if e.get("trust_tier") == "CORROBORATED")
    untrusted_count = sum(1 for e in evidence_list if e.get("trust_tier") == "UNTRUSTED")

    # Use centralized policy for classification
    classification = apply_severity_floor(
        classify_confidence(confidence),
        alert.get("high_severity_techniques") or [],
    )
    action = get_action_for_classification(classification, alert)
    decision_reason = get_decision_reason(classification, confidence, evidence_list)

    # A preview is advisory only; execution is a separate, audited API workflow.
    if is_containment_authorized(classification):
        simulated_detail = {
            "recommended_action": "ISOLATE_HOST",
            "target_host": target_asset,
            "related_source_ip": source_ip,
            "execution_status": "NOT_DISPATCHED",
            "safety_note": "Recommendation only. Use the gated action workflow to simulate or execute.",
        }
    elif classification == "UNCERTAIN":
        simulated_detail = {
            "escalation_target": "SOC Tier-2 Review Queue",
            "analyst_brief": {
                "summary": f"Incident {alert.get('alert_id')} requires analyst verification.",
                "confidence_score": confidence,
                "evidence_summary": f"Total items: {len(evidence_list)} (Verified: {verified_count}, Corroborated: {corroborated_count}, Untrusted: {untrusted_count})",
                "recommended_next_steps": [
                    "Review and verify the cited telemetry.",
                    "Confirm asset ownership and business criticality.",
                    "Document the disposition before any containment action.",
                ]
            }
        }
    else:  # BENIGN
        simulated_detail = {
            "monitoring_status": "Recommended",
            "safety_note": "No containment action is recommended; continue monitoring.",
            "execution_status": "NOT_DISPATCHED",
        }

    return {
        "confidence": confidence,
        "classification": classification,
        "action": action,
        "scoring_method": confidence_data.get("method", "WEIGHTED_TRUST"),
        "decision_reason": decision_reason,
        "simulated_detail": simulated_detail,
        "evidence_counts": {
            "total": len(evidence_list),
            "verified": verified_count,
            "corroborated": corroborated_count,
            "untrusted": untrusted_count
        }
    }
