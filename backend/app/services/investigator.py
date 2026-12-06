"""AI Threat Investigator Service — structured tool-calling + evidence grounding validator."""

import json
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    AdaptationLog,
    AIInvestigation,
    CanaryToken,
    DecoyAsset,
    GraphEdge,
    Incident,
    RecommendedAction,
    SecurityEvent,
)
from app.services.audit import record_audit_log

logger = get_logger("investigator")


def _tool_get_incident_context(db: Session, incident_id: str) -> Dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if not inc:
        return {"error": "incident_not_found"}
    return {
        "incident_id": inc.id,
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "risk_score": inc.risk_score,
        "confidence": inc.confidence,
        "primary_actor_ip": inc.primary_actor_ip,
        "suspected_objective": inc.suspected_objective,
        "first_seen_at": inc.first_seen_at.isoformat(),
        "last_seen_at": inc.last_seen_at.isoformat(),
    }


def _tool_list_incident_events(db: Session, incident_id: str) -> List[Dict[str, Any]]:
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.incident_id == incident_id)
            .order_by(SecurityEvent.timestamp.asc())
        )
    )
    results = []
    for ev in events:
        asset = db.get(DecoyAsset, ev.asset_id) if ev.asset_id else None
        results.append({
            "event_id": ev.id,
            "timestamp": ev.timestamp.isoformat(),
            "asset_id": ev.asset_id,
            "asset_name": asset.name if asset else None,
            "source_ip": ev.source_ip,
            "protocol": ev.protocol,
            "action": ev.action,
            "target_resource": ev.target_resource,
            "severity": ev.severity,
            "risk_score": ev.risk_score,
            "canary_id": ev.canary_id,
            "telemetry_origin": ev.telemetry_origin,
            "matched_rules": ev.matched_rules,
        })
    return results


def _tool_get_canary_hits(db: Session, incident_id: str) -> List[Dict[str, Any]]:
    events = list(
        db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.incident_id == incident_id,
                SecurityEvent.canary_id.is_not(None),
            )
        )
    )
    hits = []
    for ev in events:
        canary = db.get(CanaryToken, ev.canary_id) if ev.canary_id else None
        if canary:
            hits.append({
                "event_id": ev.id,
                "canary_id": canary.id,
                "label": canary.label,
                "token_type": canary.token_type,
                "token_preview": canary.token_preview,
                "placement_location": canary.placement_location,
                "trigger_count": canary.trigger_count,
            })
    return hits


def _tool_get_actor_graph(db: Session, incident_id: str) -> List[Dict[str, Any]]:
    edges = list(
        db.scalars(select(GraphEdge).where(GraphEdge.incident_id == incident_id))
    )
    return [
        {
            "source": e.source_label,
            "target": e.target_label,
            "relationship": e.relationship_type,
            "provenance": e.provenance,
            "confidence": e.confidence,
            "evidence_event_ids": e.evidence_event_ids,
        }
        for e in edges
    ]


def _tool_get_adaptation_history(db: Session, incident_id: str) -> List[Dict[str, Any]]:
    logs = list(
        db.scalars(
            select(AdaptationLog).where(AdaptationLog.incident_id == incident_id)
        )
    )
    return [
        {
            "adaptation_id": l.id,
            "asset_id": l.asset_id,
            "action_taken": l.action_taken,
            "reason": l.reason,
            "trigger_event_ids": l.trigger_event_ids,
        }
        for l in logs
    ]


TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "get_incident_context",
            "description": "Retrieve core metadata, actor IP, risk score, and objective for an incident.",
            "parameters": {"type": "object", "properties": {"incident_id": {"type": "string"}}, "required": ["incident_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_incident_events",
            "description": "List all chronological SecurityEvents linked to the incident with rule matches.",
            "parameters": {"type": "object", "properties": {"incident_id": {"type": "string"}}, "required": ["incident_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_canary_hits",
            "description": "Retrieve synthetic canary credentials accessed or reused in this incident.",
            "parameters": {"type": "object", "properties": {"incident_id": {"type": "string"}}, "required": ["incident_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_actor_graph",
            "description": "Retrieve observed and inferred behavioural graph relationships for the incident.",
            "parameters": {"type": "object", "properties": {"incident_id": {"type": "string"}}, "required": ["incident_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_adaptation_history",
            "description": "Retrieve Adaptive Deception Engine responses triggered by this incident.",
            "parameters": {"type": "object", "properties": {"incident_id": {"type": "string"}}, "required": ["incident_id"]},
        },
    },
]


def _dispatch_tool(db: Session, name: str, args: Dict[str, Any], default_incident_id: str) -> Any:
    inc_id = args.get("incident_id") or default_incident_id
    if name == "get_incident_context":
        return _tool_get_incident_context(db, inc_id)
    if name == "list_incident_events":
        return _tool_list_incident_events(db, inc_id)
    if name == "get_canary_hits":
        return _tool_get_canary_hits(db, inc_id)
    if name == "get_actor_graph":
        return _tool_get_actor_graph(db, inc_id)
    if name == "get_adaptation_history":
        return _tool_get_adaptation_history(db, inc_id)
    return {"error": f"unknown_tool:{name}"}


def _extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """Tolerantly extract a JSON object from model output (prose, fences, or mixed)."""
    if not text:
        return None
    cleaned = text.strip()

    # Direct parse
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass

    # Markdown code fence
    if cleaned.startswith("```"):
        body = cleaned.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
        try:
            parsed = json.loads(body)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            cleaned = body

    # Outermost braces scan
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _deterministic_grounded_analysis(
    db: Session,
    incident: Incident,
) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    """Deterministic fallback investigation grounded exclusively in tool outputs."""
    tool_calls_log: List[Dict[str, Any]] = []

    ctx = _tool_get_incident_context(db, incident.id)
    tool_calls_log.append({"tool": "get_incident_context", "args": {"incident_id": incident.id}, "result_count": 1})

    events = _tool_list_incident_events(db, incident.id)
    tool_calls_log.append({"tool": "list_incident_events", "args": {"incident_id": incident.id}, "result_count": len(events)})

    canaries = _tool_get_canary_hits(db, incident.id)
    tool_calls_log.append({"tool": "get_canary_hits", "args": {"incident_id": incident.id}, "result_count": len(canaries)})

    graph_edges = _tool_get_actor_graph(db, incident.id)
    tool_calls_log.append({"tool": "get_actor_graph", "args": {"incident_id": incident.id}, "result_count": len(graph_edges)})

    adaptations = _tool_get_adaptation_history(db, incident.id)
    tool_calls_log.append({"tool": "get_adaptation_history", "args": {"incident_id": incident.id}, "result_count": len(adaptations)})

    valid_event_ids = [e["event_id"] for e in events]
    unique_rules = []
    for e in events:
        for r in e.get("matched_rules") or []:
            rid = r.get("rule_id")
            if rid and rid not in unique_rules:
                unique_rules.append(rid)

    why_suspicious: List[str] = []
    for e in events:
        rules_str = ", ".join(r.get("rule_id", "") for r in (e.get("matched_rules") or []))
        why_suspicious.append(
            f"Event `{e['event_id']}`: `{e['action']}` on `{e['target_resource']}` "
            f"(severity={e['severity']}, score={e['risk_score']}, rules=[{rules_str}])."
        )
    if canaries:
        for c in canaries:
            why_suspicious.append(
                f"Canary `{c['label']}` ({c['token_preview']}) planted at `{c['placement_location']}` "
                f"was triggered in event `{c['event_id']}` — zero legitimate users should possess this synthetic credential."
            )

    inferred_edges = [g for g in graph_edges if g["provenance"] == "inferred"]
    inferred_objectives = [
        {
            "objective": ctx["suspected_objective"].replace("_", " ").title(),
            "confidence": ctx["confidence"],
            "supporting_event_ids": valid_event_ids,
            "reasoning": (
                f"Observed {len(events)} correlated event(s) from {ctx['primary_actor_ip']} "
                f"with {len(canaries)} canary trigger(s) and {len(inferred_edges)} inferred behavioural pivot(s)."
            ),
        }
    ]

    recommended_actions: List[Dict[str, Any]] = [
        {
            "title": f"Advisory: Block or rate-limit source IP {ctx['primary_actor_ip']} at perimeter WAF/firewall",
            "action_type": "block_ip_advisory",
            "rationale": f"Verified {len(events)} hostile deception event(s) originating from {ctx['primary_actor_ip']}.",
            "evidence_event_ids": valid_event_ids[:5],
        },
        {
            "title": "Enable enhanced deception capture & tarpit on targeted decoy assets",
            "action_type": "adapt_decoy_policy",
            "rationale": "Keeps attacker engaged in isolated decoy surface to extract additional TTPs safely.",
            "evidence_event_ids": valid_event_ids[:5],
        },
    ]
    if canaries:
        recommended_actions.insert(
            0,
            {
                "title": "Advisory: Audit production logs for any lateral use of exposed credential patterns",
                "action_type": "rotate_real_creds_advisory",
                "rationale": f"Actor harvested and reused synthetic canary `{canaries[0]['label']}` (event `{canaries[0]['event_id']}`).",
                "evidence_event_ids": [c["event_id"] for c in canaries],
            },
        )

    structured = {
        "why_suspicious": why_suspicious,
        "inferred_objectives": inferred_objectives,
        "evidence_citations": valid_event_ids,
        "confidence_assessment": {
            "score": ctx["confidence"],
            "basis": f"Grounded in {len(events)} telemetry event(s), {len(canaries)} canary hit(s), and {len(adaptations)} deception adaptation(s).",
        },
        "recommended_actions": recommended_actions,
    }

    markdown = (
        f"### Threat Assessment — {ctx['title']}\n\n"
        f"**Observed Telemetry:** {len(events)} event(s) from `{ctx['primary_actor_ip']}` "
        f"(Peak Risk: **{ctx['risk_score']}/100**, Severity: **{ctx['severity'].upper()}**).\n\n"
        f"**Why It Is Suspicious:**\n"
        + "\n".join(f"- {item}" for item in why_suspicious)
        + f"\n\n**Inferred Attacker Objective:** {inferred_objectives[0]['objective']} "
        f"(Confidence: {int(ctx['confidence'] * 100)}%).\n\n"
        f"**Adaptive Response Status:** {len(adaptations)} automated deception adaptation(s) recorded.\n"
    )
    return structured, markdown, tool_calls_log


def _verify_grounding(
    db: Session,
    incident_id: str,
    structured_report: Dict[str, Any],
) -> Tuple[Dict[str, Any], bool]:
    """Ensure every cited event_id actually exists in this incident's telemetry."""
    valid_ids = set(
        db.scalars(
            select(SecurityEvent.id).where(SecurityEvent.incident_id == incident_id)
        )
    )
    cited = structured_report.get("evidence_citations") or []
    verified_citations = [eid for eid in cited if eid in valid_ids]
    had_unverified = len(verified_citations) != len(cited)
    structured_report["evidence_citations"] = verified_citations

    for rec in structured_report.get("recommended_actions") or []:
        ev_ids = rec.get("evidence_event_ids") or []
        clean_ids = [eid for eid in ev_ids if eid in valid_ids]
        if len(clean_ids) != len(ev_ids):
            had_unverified = True
        rec["evidence_event_ids"] = clean_ids or list(valid_ids)[:3]

    return structured_report, (not had_unverified and len(verified_citations) > 0)


def _run_llm_tool_investigation(
    db: Session,
    incident: Incident,
) -> Optional[Tuple[Dict[str, Any], str, List[Dict[str, Any]], str, str]]:
    """Invoke OpenAI-compatible LLM with strict tool-calling and JSON schema output."""
    settings = get_settings()
    if not settings.llm_api_key or not settings.llm_provider:
        return None

    url = f"{settings.llm_base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.llm_api_key}",
        "Content-Type": "application/json",
    }
    messages: List[Dict[str, Any]] = [
        {
            "role": "system",
            "content": (
                "You are MIRAGE AI Threat Investigator. You MUST call the provided tools to inspect real "
                "incident telemetry before forming conclusions. NEVER invent event IDs, IPs, or canary hits. "
                "Distinguish observed facts from inferred objectives. Return valid JSON with keys: "
                "why_suspicious (list of strings), inferred_objectives (list of {objective, confidence, supporting_event_ids, reasoning}), "
                "evidence_citations (list of exact event_id strings), confidence_assessment ({score, basis}), "
                "recommended_actions (list of {title, action_type, rationale, evidence_event_ids}), and findings_markdown (string)."
            ),
        },
        {
            "role": "user",
            "content": f"Investigate incident_id={incident.id}. Gather all facts via tools first, then output the JSON report.",
        },
    ]

    tool_calls_log: List[Dict[str, Any]] = []
    try:
        with httpx.Client(timeout=60.0) as client:
            for _ in range(4):
                resp = client.post(
                    url,
                    headers=headers,
                    json={
                        "model": settings.llm_model,
                        "messages": messages,
                        "tools": TOOL_DEFINITIONS,
                        "tool_choice": "auto",
                        "temperature": 0.1,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                choice = data["choices"][0]["message"]
                messages.append(choice)

                tool_calls = choice.get("tool_calls") or []
                if not tool_calls:
                    content = choice.get("content") or ""
                    parsed = _extract_json_object(content)

                    # Repair round: ask the model to re-emit strictly as JSON
                    if parsed is None:
                        try:
                            repair_msgs = messages + [
                                {
                                    "role": "user",
                                    "content": (
                                        "Your previous message was not valid JSON. Re-emit the report as "
                                        "ONE JSON object only — no prose, no markdown, no code fences — with "
                                        "exactly these keys: why_suspicious, inferred_objectives, "
                                        "evidence_citations, confidence_assessment, recommended_actions, "
                                        "findings_markdown."
                                    ),
                                }
                            ]
                            repair_resp = client.post(
                                url,
                                headers=headers,
                                json={
                                    "model": settings.llm_model,
                                    "messages": repair_msgs,
                                    "temperature": 0.0,
                                },
                            )
                            repair_resp.raise_for_status()
                            parsed = _extract_json_object(
                                repair_resp.json()["choices"][0]["message"].get("content") or ""
                            )
                        except Exception as repair_exc:
                            logger.warning("LLM JSON repair round failed: %s", repair_exc)
                            parsed = None

                    if parsed is not None:
                        markdown = parsed.pop("findings_markdown", None) or content or "Investigation completed."
                        return parsed, markdown, tool_calls_log, settings.llm_provider, settings.llm_model
                    # Unparseable content — keep iterating in case the model
                    # calls tools again, otherwise fall back below.
                    continue

                for tc in tool_calls:
                    fn_name = tc["function"]["name"]
                    fn_args = json.loads(tc["function"].get("arguments") or "{}")
                    result = _dispatch_tool(db, fn_name, fn_args, incident.id)
                    tool_calls_log.append({"tool": fn_name, "args": fn_args, "result_count": len(result) if isinstance(result, list) else 1})
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "content": json.dumps(result, default=str),
                    })
    except Exception as exc:
        logger.warning("LLM investigation failed, falling back to deterministic engine: %s", exc)
        return None
    return None


def investigate_incident(
    db: Session,
    incident: Incident,
    actor_user_id: Optional[str] = None,
) -> AIInvestigation:
    llm_result = _run_llm_tool_investigation(db, incident)
    if llm_result is not None:
        structured, markdown, tool_calls_log, provider, model_name = llm_result
        status = "completed"
    else:
        structured, markdown, tool_calls_log = _deterministic_grounded_analysis(db, incident)
        provider = "deterministic_fallback"
        model_name = "mirage-evidence-synthesizer-v1"
        status = "degraded" if get_settings().llm_api_key else "completed"

    verified_report, grounding_ok = _verify_grounding(db, incident.id, structured)

    investigation = AIInvestigation(
        incident_id=incident.id,
        provider=provider,
        model_name=model_name,
        status=status,
        tool_calls_log=tool_calls_log,
        findings_markdown=markdown,
        structured_report=verified_report,
        grounding_verified=grounding_ok,
    )
    db.add(investigation)
    db.flush()

    for rec in verified_report.get("recommended_actions") or []:
        allowed_types = {
            "block_ip_advisory",
            "rotate_real_creds_advisory",
            "adapt_decoy_policy",
            "deploy_canary",
            "isolate_segment_advisory",
        }
        action_type = rec.get("action_type", "block_ip_advisory")
        if action_type not in allowed_types:
            action_type = "block_ip_advisory"
        db.add(
            RecommendedAction(
                incident_id=incident.id,
                investigation_id=investigation.id,
                title=str(rec.get("title", "Review incident telemetry"))[:250],
                action_type=action_type,
                rationale=str(rec.get("rationale", "Grounded in correlated incident telemetry.")),
                evidence_event_ids=rec.get("evidence_event_ids") or [],
                status="pending",
            )
        )

    record_audit_log(
        db,
        actor_type="ai_advisory",
        actor_user_id=actor_user_id,
        action="incident_investigated",
        resource_type="incident",
        resource_id=incident.id,
        details={"investigation_id": investigation.id, "provider": provider, "grounding_verified": grounding_ok},
    )
    db.commit()
    db.refresh(investigation)
    return investigation
