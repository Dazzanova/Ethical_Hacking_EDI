import json
import os
from typing import Literal, Dict, Any, List, Optional
from uuid import uuid4

from langgraph.graph import StateGraph, START, END
from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool

from app.schemas.schemas import Alert, EvidenceItem, Decision
from app.services.tools import log_lookup, asset_criticality_lookup
from app.services.integrations.threat_intel_service import lookup_threat_intel
from app.services.confidence_policy import get_policy
from app.services.guardrails import render_alert_section, validate_decision
from app.core.config import get_settings

# ── System prompt ────────────────────────────────────────────────────────────────

SYSTEM_PROMPT_TEMPLATE = """You are CAIRA, a SOC incident response agent. Investigate security alerts 
using three tools: log_lookup_tool, threat_intel_tool, and asset_criticality_tool.

## INVESTIGATION PROTOCOL (MANDATORY)
1. Call log_lookup_tool → check user activity
2. Call threat_intel_tool → check IP reputation
3. Call asset_criticality_tool → check target value
4. ONLY THEN call submit_decision_tool with your analysis

## REASONING FORMAT
Before calling submit_decision, output your analysis in this structure:
- Evidence summary (what each tool returned)
- Threat assessment (why this is/isn't malicious)
- Confidence calculation (weighted score)
- Alternative hypotheses considered

## CRITICAL RULES
- NEVER call submit_decision_tool until all three distinct investigation tools returned results
- NEVER skip any tool — all three are required
- If evidence conflicts, note it explicitly
- Do NOT make up evidence. If a tool returns "no record found", note this honestly.
- The LLM's self-reported confidence (llm_reported_confidence) must NOT be used for the 
  final decision or action. Store it separately and only report it in the response metadata.
- For action decisions: >= {malicious_threshold} malicious/isolate_host,
  {uncertain_threshold}-{malicious_threshold} uncertain/escalate,
  < {uncertain_threshold} benign/none. These values come from the active confidence policy.
- Cap the investigation at 15 tool calls total to prevent infinite loops.
"""


def build_system_prompt() -> str:
    policy = get_policy()
    return SYSTEM_PROMPT_TEMPLATE.format(
        malicious_threshold=policy.malicious_threshold,
        uncertain_threshold=policy.uncertain_threshold,
    )

# ── LLM factory (provider-switched) ─────────────────────────────────────────────

def build_llm():
    """
    Build the LLM from config.yaml agent.provider.
    Fails fast if the required env var for the configured provider is missing.
    """
    settings = get_settings()
    provider = settings.agent.provider

    if provider == "anthropic":
        key = os.getenv("ANTHROPIC_API_KEY")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY required when agent.provider=anthropic")
        return ChatAnthropic(
            model=settings.agent.anthropic.model,
            anthropic_api_key=key,
            temperature=0.0,
            timeout=float(os.getenv("CAIRA_LLM_TIMEOUT_SECONDS", "120")),
        )

    elif provider == "openai_compat":
        # Any OpenAI-compatible provider (BharatCode, Groq, Together, local server, etc.)
        # Set model/base_url in config.yaml under agent.openai_compat
        key = os.getenv("OPENAI_COMPAT_API_KEY")
        if not key:
            raise RuntimeError(
                "OPENAI_COMPAT_API_KEY required when agent.provider=openai_compat.\n"
                "Set it in backend/.env or export it before starting the server."
            )
        return ChatOpenAI(
            model=settings.agent.openai_compat.model,
            api_key=key,
            base_url=settings.agent.openai_compat.base_url,
            temperature=0.0,
            timeout=float(os.getenv("CAIRA_LLM_TIMEOUT_SECONDS", "120")),
        )

    else:
        raise RuntimeError(f"Unknown agent.provider: {provider!r}. Valid values: 'anthropic', 'openai_compat'")


# ── Lazy LLM initialization ─────────────────────────────────────────────────────
# Starts as None so tests can patch `llm` before it's built.
# Built on first real use (call_agent), not at import time.
llm: Any = None

# ── Real tools (bound to DB session) ──────────────────────────────────────────

@tool
def log_lookup_tool(user: str) -> Dict[str, Any]:
    """Real log lookup — queries the SQLite DB via log_lookup()."""
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        result = log_lookup(db, user)
        return result.model_dump()
    finally:
        db.close()


@tool
def threat_intel_tool(ip: str) -> Dict[str, Any]:
    """Threat-intel lookup.

    Uses the configured provider (local SQLite by default, or an external
    provider such as AbuseIPDB). An unavailable external provider returns an
    explicit error payload rather than fabricated evidence.
    """
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        return lookup_threat_intel(db, ip).to_tool_result()
    finally:
        db.close()


@tool
def asset_criticality_tool(user_or_asset: str) -> Dict[str, Any]:
    """Real asset criticality lookup — queries the SQLite DB via asset_criticality_lookup()."""
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        result = asset_criticality_lookup(db, user_or_asset)
        return result.model_dump()
    finally:
        db.close()


@tool
def submit_decision_tool(
    verdict: Literal["benign", "uncertain", "malicious"] = "uncertain",
    confidence: float = 0.0,
    action: Literal["none", "escalate", "isolate_host", "block_ip"] = "escalate",
    cited_evidence: str = "",
    reasoning: str = "",
    llm_reported_confidence: float = 0.0,
) -> Dict[str, Any]:
    """
    Tool the LLM calls to submit its decision.
    """
    cited_list = [c.strip() for c in cited_evidence.split(",") if c.strip()] if isinstance(cited_evidence, str) else []
    return {
        "verdict": verdict,
        "confidence": confidence,
        "llm_reported_confidence": llm_reported_confidence or confidence,
        "action": action,
        "cited_evidence": cited_list,
        "reasoning": reasoning,
    }


# ── State ────────────────────────────────────────────────────────────────────────

class AgentState(dict):
    """CAIRA agent state — stored as key/value pairs."""
    alert: Alert
    evidence_log: List[EvidenceItem]
    tool_call_count: int
    unique_tools_called: List[str]  # Track which unique tools have been called
    final_decision: Optional[Decision]
    llm_reported_confidence: float
    step: str
    messages: List[Any]


# ── Node: Agent (LLM + tool calls) ────────────────────────────────────────────

def call_agent(state: AgentState) -> dict:
    """
    The LLM reads the current state + system prompt, decides which tool to call next,
    or calls submit_decision when investigation is complete.
    """
    progress_callback = state.get("progress_callback")
    if progress_callback:
        progress_callback({"event": "stage", "stage": "AGENT_REASONING", "progress": 15})
    # Lazy build: only construct LLM on first real use (not at import time).
    global llm
    if llm is None:
        llm = build_llm()

    messages = [SystemMessage(content=build_system_prompt())]

    if state.get("alert"):
        # Alert fields are attacker-influenced: render them as a delimited data
        # block so injected instructions cannot masquerade as system prompts.
        messages.append(HumanMessage(content=render_alert_section(state["alert"])))

    if state.get("evidence_log"):
        ev_lines = []
        for e in state["evidence_log"]:
            tool_name = getattr(e, "source_tool", e.get("source_tool", "") if isinstance(e, dict) else "")
            tier = getattr(e, "trust_tier", e.get("trust_tier", "") if isinstance(e, dict) else "")
            strength = float(getattr(e, "raw_strength", e.get("raw_strength", 0.0) if isinstance(e, dict) else 0.0))
            content = getattr(e, "content", e.get("content", {}) if isinstance(e, dict) else {})
            evidence_id = getattr(e, "evidence_id", e.get("evidence_id", "") if isinstance(e, dict) else "")
            ev_lines.append(
                f"- evidence_id={evidence_id}; tool={tool_name}; tier={tier}; "
                f"strength={strength:.2f}; result={json.dumps(content, sort_keys=True, default=str)}"
            )
        messages.append(HumanMessage(content="Evidence gathered so far:\n" + "\n".join(ev_lines)))

    messages.append(
        HumanMessage(content=f"Tool call count: {state.get('tool_call_count', 0)}/15")
    )

    state_msgs = state.get("messages", [])
    if state_msgs:
        messages.extend(state_msgs)

    bound_llm = llm.bind_tools([log_lookup_tool, threat_intel_tool, asset_criticality_tool, submit_decision_tool])
    result = bound_llm.invoke(messages)
    
    new_messages = list(state_msgs) + [result]
    return {
        "messages": new_messages,
        "step": "decide" if getattr(result, "tool_calls", None) else "investigate"
    }


# ── Node: Execute whatever tool the LLM called ─────────────────────────────────

def execute_tool(state: AgentState) -> dict:
    """Execute every requested tool and return matching protocol tool messages."""
    progress_callback = state.get("progress_callback")
    if progress_callback:
        progress_callback({"event": "stage", "stage": "TOOLS", "progress": 25})
    messages = list(state.get("messages", []))
    if not messages:
        return {}

    tool_calls = getattr(messages[-1], "tool_calls", []) or []
    if not tool_calls:
        return {}

    tools_map = {
        "log_lookup_tool": log_lookup_tool,
        "threat_intel_tool": threat_intel_tool,
        "asset_criticality_tool": asset_criticality_tool,
    }
    required_tools = set(tools_map)
    evidence_log = list(state.get("evidence_log", []))
    unique_tools = list(state.get("unique_tools_called", []))
    count = int(state.get("tool_call_count", 0))
    tool_messages = []
    final_decision = state.get("final_decision")
    violations = []

    for tool_call in tool_calls:
        name = tool_call.get("name", "")
        args = tool_call.get("args", {})
        call_id = tool_call.get("id") or f"call-{uuid4().hex}"
        count += 1

        if count > 15:
            payload = {"error": "Investigation tool-call budget exhausted; decision must use existing evidence."}
            tool_messages.append(ToolMessage(content=json.dumps(payload), tool_call_id=call_id))
            continue

        if name == "submit_decision_tool":
            if not required_tools.issubset(set(unique_tools)):
                missing = sorted(required_tools - set(unique_tools))
                payload = {"error": "Decision rejected; all three investigation tools are required.", "missing_tools": missing}
                tool_messages.append(ToolMessage(content=json.dumps(payload), tool_call_id=call_id))
                continue
            validated, violations = validate_decision(args)
            alert_obj = state.get("alert")
            alert_id_val = getattr(
                alert_obj,
                "alert_id",
                alert_obj.get("alert_id", "") if isinstance(alert_obj, dict) else "",
            )
            final_decision = Decision(
                alert_id=alert_id_val,
                verdict=validated["verdict"],
                confidence=float(validated["confidence"]),
                llm_reported_confidence=float(args.get("llm_reported_confidence", validated["confidence"])),
                action=validated["action"],
                cited_evidence=validated["cited_evidence"],
            )
            tool_messages.append(ToolMessage(content=json.dumps({"accepted": True}), tool_call_id=call_id))
            continue

        func = tools_map.get(name)
        required_arg = {
            "log_lookup_tool": "user",
            "threat_intel_tool": "ip",
            "asset_criticality_tool": "user_or_asset",
        }.get(name)
        if func is None or not isinstance(args, dict):
            payload = {"error": f"Unknown or invalid tool call: {name}"}
            tool_messages.append(ToolMessage(content=json.dumps(payload), tool_call_id=call_id))
            continue
        if required_arg not in args:
            payload = {"error": f"{name} requires argument {required_arg}"}
            tool_messages.append(ToolMessage(content=json.dumps(payload), tool_call_id=call_id))
            continue

        if progress_callback:
            progress_callback({"event": "tool_started", "tool": name, "call_id": call_id})
        result = None
        for attempt in range(2):
            try:
                result = func.invoke(args)
                break
            except Exception as exc:
                if attempt == 1:
                    result = {"error": f"{type(exc).__name__}: {exc}"}

        if (
            isinstance(result, dict)
            and result.get("tool_completed")
            and "error" in result
        ):
            # A configured external provider was unavailable. The tool did run,
            # so it counts toward the required-tool gate, but no evidence is
            # appended and confidence/containment cannot be affected.
            if progress_callback:
                progress_callback(
                    {
                        "event": "tool_failed",
                        "tool": name,
                        "error": str(result.get("error", "integration unavailable")),
                        "integration_status": result.get("status"),
                        "provider": result.get("provider"),
                    }
                )
            if name not in unique_tools:
                unique_tools.append(name)
            tool_messages.append(
                ToolMessage(content=json.dumps(result, default=str), tool_call_id=call_id)
            )
            continue

        if not isinstance(result, dict) or "error" in result:
            if progress_callback:
                progress_callback({"event": "tool_failed", "tool": name, "error": str(result.get("error", "Tool returned an invalid result")) if isinstance(result, dict) else "Tool returned an invalid result"})
            tool_messages.append(ToolMessage(content=json.dumps(result, default=str), tool_call_id=call_id))
            continue

        content = result.get("content") if isinstance(result.get("content"), dict) else {"data": str(result.get("content", ""))}
        evidence_item = EvidenceItem(
            source_tool=name,
            trust_tier=result.get("trust_tier", "corroborated"),
            content=content,
            raw_strength=float(result.get("raw_strength", 0.0)),
            source_id=result.get("source_id") or content.get("source_id"),
            independence_group=result.get("independence_group") or content.get("independence_group"),
            reliability=float(result.get("reliability", content.get("reliability", 1.0)) or 1.0),
            signal=result.get("signal") or content.get("signal"),
            observed_at=result.get("observed_at") or content.get("observed_at"),
        )
        evidence_item.evidence_id = f"EV-{uuid4().hex[:6].upper()}"
        evidence_log.append(evidence_item)
        if progress_callback:
            progress_callback({"event": "tool_succeeded", "tool": name, "evidence": evidence_item.model_dump()})
        if name not in unique_tools:
            unique_tools.append(name)
        tool_messages.append(
            ToolMessage(content=json.dumps(result, sort_keys=True, default=str), tool_call_id=call_id)
        )

    update = {
        "messages": messages + tool_messages,
        "evidence_log": evidence_log,
        "tool_call_count": count,
        "unique_tools_called": unique_tools,
    }
    if final_decision is not None:
        update.update({"final_decision": final_decision, "guardrail_violations": violations, "step": "end"})
    else:
        update["step"] = "investigate"
    return update


# ── Routing Logic & Graph Compilation ──────────────────────────────────────────

def route_after_agent(state: AgentState) -> str:
    messages = state.get("messages", [])
    if not messages:
        return "agent"
    last_msg = messages[-1]
    tool_calls = getattr(last_msg, "tool_calls", None)
    if not tool_calls:
        return "agent"  # nudge if LLM replied without tool calls
    return "execute_tool"


def route_after_execute(state: AgentState) -> str:
    if state.get("final_decision") is not None or state.get("step") == "end":
        # Hard enforcement: require all three distinct investigation tools.
        unique_tools = state.get("unique_tools_called", [])
        if len(set(unique_tools)) >= 3:
            return END
        else:
            # Force another iteration — LLM must call more tools
            return "agent"
    return "agent"


_graph_builder = StateGraph(AgentState)
_graph_builder.add_node("agent", call_agent)
_graph_builder.add_node("execute_tool", execute_tool)
_graph_builder.set_entry_point("agent")

_graph_builder.add_conditional_edges(
    "agent",
    route_after_agent,
    {
        "execute_tool": "execute_tool",
        "agent": "agent",
    }
)
_graph_builder.add_conditional_edges(
    "execute_tool",
    route_after_execute,
    {
        "agent": "agent",
        END: END,
    }
)

compiled_graph = _graph_builder.compile()


# ── Force decision when LLM fails to submit one ──────────────────────────────────

def force_decision(alert_id: str, evidence_log: List[EvidenceItem], force_recalc: bool = False) -> Decision:
    """
    Generate a decision when LLM fails to submit one or submits too early.
    Uses computed confidence from evidence and provides structured reasoning.
    """
    from app.services.investigation import compute_confidence
    from app.services.decision import resolve_action, resolve_verdict
    
    if not evidence_log:
        return Decision(
            alert_id=alert_id,
            verdict="uncertain",
            confidence=0.5,
            llm_reported_confidence=0.5,
            action="escalate",
            cited_evidence=[],
        )
    
    # Compute confidence from evidence
    computed_confidence = compute_confidence(evidence_log)
    
    # Build detailed reasoning from evidence
    reasoning_parts = []
    cited_evidence = []
    for i, ev in enumerate(evidence_log, 1):
        reasoning_parts.append(
            f"{i}. {ev.source_tool}: {ev.trust_tier} (strength: {ev.raw_strength:.2f})"
        )
        cited_evidence.append(ev.evidence_id if hasattr(ev, 'evidence_id') else f"EV-{i}")
    
    reasoning = "Evidence-gated investigation:\n" + "\n".join(reasoning_parts)
    
    # Determine action and verdict from computed confidence
    action = resolve_action(computed_confidence)
    verdict = resolve_verdict(computed_confidence)
    
    # If force_recalc, override LLM's self-reported confidence
    llm_reported = computed_confidence if force_recalc else computed_confidence
    
    return Decision(
        alert_id=alert_id,
        verdict=verdict,
        confidence=computed_confidence,
        llm_reported_confidence=llm_reported,
        action=action,
        cited_evidence=cited_evidence,
        decision_reason=reasoning,
    )


# ── Real investigation entrypoint ──────────────────────────────────────────────

def run_agent_investigation(db, alert_id_str: str, progress_callback=None):
    """
    Executes the LangGraph investigation agent for a given alert ID.
    Calculates weighted confidence based on evidence and overrides LLM self-reports.
    """
    from app.models.domain import AlertRecord
    from app.schemas.schemas import Alert, Decision
    from app.services.investigation import compute_confidence
    from app.services.decision import resolve_action, resolve_verdict

    alert_record = db.query(AlertRecord).filter(AlertRecord.alert_id == alert_id_str).first()
    if not alert_record:
        raise ValueError(f"Alert {alert_id_str} not found")

    alert = Alert(
        alert_id=alert_record.alert_id,
        alert_type=alert_record.type,
        source_ip=alert_record.source_ip,
        target_user=alert_record.target_asset,
        timestamp=str(alert_record.timestamp),
        user=alert_record.user,
        target_asset=alert_record.target_asset,
        description=alert_record.description,
    )

    initial_state = {
        "alert": alert,
        "evidence_log": [],
        "tool_call_count": 0,
        "unique_tools_called": [],
        "messages": [],
        "final_decision": None,
        "step": "investigate",
        "progress_callback": progress_callback,
    }

    if progress_callback:
        progress_callback({"event": "stage", "stage": "AGENT_REASONING", "progress": 10})

    # Bound LLM/tool loops while allowing all three lookups and a decision retry.
    result = compiled_graph.invoke(initial_state, config={"recursion_limit": 40})

    evidence_log = result.get("evidence_log", [])
    raw_decision = result.get("final_decision")

    # Force decision if LLM failed to submit one (timeout or loop detected)
    if not raw_decision:
        raw_decision = force_decision(alert_id_str, evidence_log)
    elif len({item.source_tool for item in evidence_log}) < 3:
        # LLM submitted too early — regenerate from evidence already collected
        raw_decision = force_decision(alert_id_str, evidence_log, force_recalc=True)

    # CRITICAL: Override the LLM's self-reported confidence with the computed trust formula
    computed_confidence = compute_confidence(evidence_log)
    llm_reported = raw_decision.confidence  # LLM's self-reported confidence

    final_action = resolve_action(computed_confidence)
    final_verdict = resolve_verdict(computed_confidence)

    raw_decision.confidence = computed_confidence
    raw_decision.llm_reported_confidence = llm_reported
    raw_decision.action = final_action
    raw_decision.verdict = final_verdict
    raw_decision.alert_id = alert_id_str

    return raw_decision, evidence_log
