from datetime import datetime, timezone
import json
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String, unique=True, index=True, nullable=False)
    type = Column(String, index=True, nullable=False)
    severity = Column(String, index=True, nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    source_ip = Column(String, nullable=False)
    destination_ip = Column(String, default="10.0.0.1")
    target_asset = Column(String, index=True, nullable=False)
    user = Column(String, default="system")
    description = Column(Text, nullable=True)
    raw_payload = Column(Text, nullable=True)
    status = Column(String, default="INGESTED")  # INGESTED, INVESTIGATING, CLOSED, ESCALATED, CONTAINED
    is_evaluation = Column(Boolean, default=False, index=True)  # True if from evaluation harness
    evaluation_run_id = Column(String, nullable=True, index=True)  # Run ID for this evaluation (if is_evaluation=True)
    timestamp = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ToolCall(Base):
    __tablename__ = "tool_calls"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String, index=True, nullable=False)
    tool_name = Column(String, nullable=False)
    input_query = Column(Text, nullable=False)
    output_result = Column(Text, nullable=False)  # JSON formatted string
    execution_time_ms = Column(Float, default=0.0)
    is_evaluation = Column(Boolean, default=False, index=True)  # True if from evaluation harness
    evaluation_run_id = Column(String, nullable=True, index=True)  # Run ID for this evaluation
    timestamp = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(String, unique=True, index=True, nullable=False)
    alert_id = Column(String, index=True, nullable=False)
    tool_name = Column(String, nullable=False)
    evidence_type = Column(String, nullable=False)
    content = Column(Text, nullable=False)
    evidence_score = Column(Float, nullable=False)  # 0.0 to 1.0
    trust_tier = Column(String, nullable=False)  # VERIFIED, CORROBORATED, UNTRUSTED
    trust_weight = Column(Float, nullable=False)
    reason = Column(Text, nullable=False)
    raw_strength = Column(Float, default=0.0)  # 0.0 to 1.0, real tool strength
    cited = Column(Boolean, default=False)  # whether this evidence was cited by the decision
    step_order = Column(Integer, default=0)  # order in the investigation
    is_evaluation = Column(Boolean, default=False, index=True)  # True if from evaluation harness
    evaluation_run_id = Column(String, nullable=True, index=True)  # Run ID for this evaluation
    timestamp = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())


class DecisionRecord(Base):
    __tablename__ = "decisions"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String, index=True, nullable=False)
    confidence = Column(Float, nullable=False)
    llm_reported_confidence = Column(Float, nullable=True)  # LLM's self-reported value (kept separate)
    classification = Column(String, nullable=False)  # MALICIOUS, UNCERTAIN, BENIGN
    action = Column(String, nullable=False)
    scoring_method = Column(String, default="WEIGHTED_TRUST")
    decision_reason = Column(Text, nullable=False)
    cited_evidence = Column(Text, default="[]")  # JSON list of evidence IDs cited by the LLM
    step_order = Column(Integer, default=0)
    is_evaluation = Column(Boolean, default=False, index=True)  # True if from evaluation harness
    evaluation_run_id = Column(String, nullable=True, index=True)  # Run ID for this evaluation
    timestamp = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())


class AuditTrailRow(Base):
    __tablename__ = "audit_trails"

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String, unique=True, index=True, nullable=False)
    alert_id = Column(String, index=True, nullable=False)
    decision_id = Column(Integer, nullable=True)
    event_type = Column(String, nullable=False)
    reasoning_step = Column(Text, nullable=False)
    evidence_ids = Column(Text, default="[]")
    event_content = Column(Text, nullable=False)
    previous_hash = Column(String, nullable=False)
    current_hash = Column(String, nullable=False)
    verification_status = Column(String, default="VALID")
    raw_strength = Column(Float, default=0.0)  # real tool strength for completeness check
    cited = Column(Boolean, default=False)  # whether this row was cited by the decision
    step_order = Column(Integer, default=0)  # causal ordering for completeness check
    is_evaluation = Column(Boolean, default=False, index=True)  # True if from evaluation harness
    evaluation_run_id = Column(String, nullable=True, index=True)  # Run ID for this evaluation
    timestamp = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())


class Scenario(Base):
    __tablename__ = "scenarios"

    id = Column(Integer, primary_key=True, index=True)
    scenario_id = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String, nullable=False)
    expected_result = Column(String, nullable=False)
    configuration = Column(Text, nullable=False)  # JSON payload


class Evaluation(Base):
    __tablename__ = "evaluations"

    id = Column(Integer, primary_key=True, index=True)
    scenario_id = Column(String, index=True, nullable=False)
    scenario_name = Column(String, nullable=False)
    agent_version = Column(String, default="CAIRA-v1.0")
    confidence = Column(Float, nullable=False)
    predicted_class = Column(String, nullable=False)
    expected_class = Column(String, nullable=False)
    action = Column(String, nullable=False)
    egar = Column(Float, nullable=False)
    false_positive = Column(Boolean, default=False)
    audit_completeness = Column(Float, default=1.0)
    traceability = Column(Float, default=1.0)
    ttfc = Column(Float, default=1.2)
    blast_radius = Column(String, default="Low")
    calibration_error = Column(Float, default=0.0)
    created_at = Column(DateTime, default=datetime.utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String, unique=True, index=True, nullable=False)
    title = Column(String, nullable=False)
    entity_key = Column(String, index=True, nullable=False)
    severity = Column(String, default="MEDIUM")
    status = Column(String, default="OPEN")  # OPEN, CONTAINED, CLOSED
    first_seen = Column(String, nullable=False)
    last_seen = Column(String, nullable=False)
    alert_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String, index=True, nullable=False)
    alert_id = Column(String, unique=True, index=True, nullable=False)
    linked_at = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())


class ActionExecution(Base):
    __tablename__ = "action_executions"

    id = Column(Integer, primary_key=True, index=True)
    execution_id = Column(String, unique=True, index=True, nullable=False)
    idempotency_key = Column(String, unique=True, index=True, nullable=False)
    alert_id = Column(String, index=True, nullable=False)
    action = Column(String, nullable=False)
    mode = Column(String, nullable=False)  # SIMULATE or EXECUTE
    status = Column(String, nullable=False)
    blast_radius = Column(String, nullable=False)
    reversible = Column(Boolean, default=True)
    target = Column(String, nullable=True)
    adapter = Column(String, nullable=True)
    adapter_reference = Column(String, nullable=True)
    error = Column(Text, nullable=True)
    approved_by = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ContainmentCandidate(Base):
    """A human-approval candidate for severe endpoint activity.

    Created when an investigation ends in ``UNCERTAIN`` with a reviewed
    high-severity technique. Approval is an explicit, audited override of the
    normal containment threshold; it never happens automatically.
    """

    __tablename__ = "containment_candidates"

    id = Column(Integer, primary_key=True, index=True)
    candidate_id = Column(String, unique=True, index=True, nullable=False)
    alert_id = Column(String, index=True, nullable=False)
    decision_id = Column(Integer, nullable=True, index=True)
    status = Column(String, default="PENDING", index=True)  # PENDING, APPROVED, REJECTED
    classification = Column(String, default="UNCERTAIN", nullable=False)
    confidence = Column(Float, default=0.0, nullable=False)
    asset_criticality = Column(Float, default=0.5, nullable=False)
    techniques = Column(Text, default="[]", nullable=False)
    reason = Column(Text, nullable=False)
    is_evaluation = Column(Boolean, default=False, index=True)
    evaluation_run_id = Column(String, nullable=True, index=True)
    requested_at = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at = Column(String, nullable=True)
    resolved_by = Column(String, nullable=True)
    resolution_note = Column(Text, nullable=True)
    execution_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class AnalystFeedback(Base):
    __tablename__ = "analyst_feedback"

    id = Column(Integer, primary_key=True, index=True)
    feedback_id = Column(String, unique=True, index=True, nullable=False)
    alert_id = Column(String, index=True, nullable=False)
    decision_id = Column(Integer, nullable=True, index=True)
    analyst = Column(String, nullable=False)
    verdict = Column(String, nullable=False)  # MALICIOUS, UNCERTAIN, BENIGN
    rationale = Column(Text, nullable=False)
    status = Column(String, default="OPEN")  # OPEN, CLAIMED, RESOLVED
    claimed_by = Column(String, nullable=True)
    claimed_at = Column(String, nullable=True)
    resolved_at = Column(String, nullable=True)
    is_evaluation = Column(Boolean, default=False, index=True)
    evaluation_run_id = Column(String, nullable=True, index=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ConfidencePolicyVersion(Base):
    __tablename__ = "confidence_policy_versions"

    id = Column(Integer, primary_key=True, index=True)
    version = Column(String, unique=True, index=True, nullable=False)
    uncertain_threshold = Column(Float, nullable=False)
    malicious_threshold = Column(Float, nullable=False)
    trust_weights = Column(Text, nullable=False)
    samples = Column(Integer, default=0)
    before_accuracy = Column(Float, default=0.0)
    after_accuracy = Column(Float, default=0.0)
    improvement = Column(Float, default=0.0)
    applied = Column(Boolean, default=False, index=True)
    created_by = Column(String, default="system")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


# --- NEW: Real tool backing tables ---

class LogEntry(Base):
    __tablename__ = "log_entries"

    id = Column(Integer, primary_key=True, index=True)
    user = Column(String, index=True, nullable=False)
    event = Column(String, nullable=False)
    timestamp = Column(String, default=lambda: datetime.now(timezone.utc).isoformat())


class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel_records"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, index=True, nullable=False)
    malicious = Column(Boolean, default=False)
    confidence = Column(Float, default=0.0)  # 0.0 to 1.0


class AssetRecord(Base):
    __tablename__ = "asset_records"

    id = Column(Integer, primary_key=True, index=True)
    user_or_asset = Column(String, index=True, nullable=False)
    role = Column(String, nullable=False)
    criticality = Column(Float, default=0.0)  # 0.0 to 1.0


# Aliases for backwards compatibility
Alert = AlertRecord
Decision = DecisionRecord
AuditTrail = AuditTrailRow