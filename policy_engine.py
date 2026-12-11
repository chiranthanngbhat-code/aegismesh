"""Zero-trust capability RBAC, policy evaluation, blast-radius budgeting, and HITL state machine."""

from __future__ import annotations

import fnmatch
import json
import sqlite3
import time
import uuid
from typing import Any, Callable

from backend.crypto_ledger import append_block
from backend.database import utc_now_iso
from backend.security_engine import SemanticThreatIndex, inspect_payload

ACTION_SEVERITY = {
    "ALLOW": 0,
    "REDACT_AND_ALLOW": 1,
    "REQUIRE_HITL": 2,
    "BLOCK": 3,
}


def _tool_matches(pattern: str, tool_name: str) -> bool:
    """Match a tool name against a comma-separated glob pattern."""
    parts = [p.strip() for p in pattern.split(",") if p.strip()]
    return any(fnmatch.fnmatchcase(tool_name, part) for part in parts)


def _policy_matches_condition(
    policy: sqlite3.Row,
    tool_name: str,
    risk_score: int,
    flags: dict[str, bool],
) -> bool:
    """Evaluate a declarative policy condition against inspection signals."""
    cond = str(policy["condition_type"])
    threshold = int(policy["threshold"])

    if cond == "risk_threshold":
        return risk_score >= threshold
    if cond == "injection_detected":
        return bool(flags.get("injection_detected"))
    if cond == "pii_detected":
        return bool(flags.get("pii_detected"))
    if cond == "exfiltration_risk":
        return bool(flags.get("exfiltration_risk"))
    if cond == "destructive_ops":
        return bool(flags.get("destructive_ops"))
    if cond == "obfuscation_detected":
        return bool(flags.get("obfuscation_detected"))
    if cond == "restricted_tool":
        return _tool_matches(str(policy["tool_pattern"]), tool_name)
    return False


def evaluate_and_enforce(
    conn: sqlite3.Connection,
    semantic_index: SemanticThreatIndex,
    agent_id: str,
    session_id: str,
    tool_name: str,
    prompt: str,
    args_text: str,
    on_event: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run full security inspection, policy enforcement, HITL queueing, and cryptographic logging."""
    started = time.perf_counter()

    agent = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
    if agent is None:
        raise ValueError(f"Unknown agent_id: {agent_id}")

    allowed_tools = json.loads(str(agent["allowed_tools"]))
    inspection = inspect_payload(prompt=prompt, args_text=args_text, semantic_index=semantic_index)
    findings = list(inspection.findings)
    risk_score = inspection.risk_score

    # Capability RBAC check
    rbac_violation = tool_name not in allowed_tools
    if rbac_violation:
        risk_score = max(risk_score, 88)
        findings.append(
            {
                "layer": "L4_CAPABILITY_RBAC",
                "code": "UNAUTHORIZED_TOOL_CAPABILITY",
                "title": "Agent Capability Boundary Violation",
                "severity": 50,
                "detail": f"Agent '{agent_id}' ({agent['role']}) is not permitted to invoke tool '{tool_name}'.",
            }
        )

    # Session cumulative blast-radius budget check
    budget_row = conn.execute(
        "SELECT COALESCE(SUM(risk_score), 0) AS total_risk, COUNT(*) AS call_count "
        "FROM telemetry_events WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    session_prior_risk = int(budget_row["total_risk"]) if budget_row else 0
    session_projected_risk = session_prior_risk + risk_score
    agent_budget = int(agent["risk_budget"])
    budget_exceeded = session_projected_risk > agent_budget

    if budget_exceeded:
        findings.append(
            {
                "layer": "L4_BLAST_RADIUS",
                "code": "SESSION_RISK_BUDGET_EXCEEDED",
                "title": "Session Cumulative Risk Budget Exceeded",
                "severity": 25,
                "detail": f"Session '{session_id}' projected risk {session_projected_risk} exceeds agent budget {agent_budget}.",
            }
        )

    # Evaluate declarative policies ordered by priority ASC
    policies = conn.execute(
        "SELECT * FROM policies WHERE enabled = 1 ORDER BY priority ASC"
    ).fetchall()

    decision = "ALLOW"
    matched_policy_id: str | None = None
    matched_policies: list[dict[str, Any]] = []

    if rbac_violation:
        decision = "BLOCK"
        matched_policy_id = "POL-RBAC-BUILTIN"

    for pol in policies:
        role_ok = pol["agent_role"] in ("*", agent["role"])
        tool_ok = _tool_matches(str(pol["tool_pattern"]), tool_name)
        if not (role_ok and tool_ok):
            continue
        if _policy_matches_condition(pol, tool_name, risk_score, inspection.flags):
            pol_action = str(pol["action"])
            matched_policies.append(
                {
                    "id": str(pol["id"]),
                    "name": str(pol["name"]),
                    "action": pol_action,
                    "priority": int(pol["priority"]),
                }
            )
            if ACTION_SEVERITY[pol_action] > ACTION_SEVERITY[decision]:
                decision = pol_action
                matched_policy_id = str(pol["id"])

    if budget_exceeded and ACTION_SEVERITY[decision] < ACTION_SEVERITY["REQUIRE_HITL"]:
        decision = "REQUIRE_HITL"
        matched_policy_id = matched_policy_id or "POL-BUDGET-BUILTIN"

    # If PII was redacted and decision was ALLOW, promote to REDACT_AND_ALLOW
    if inspection.flags.get("pii_detected") and decision == "ALLOW":
        decision = "REDACT_AND_ALLOW"

    latency_ms = round((time.perf_counter() - started) * 1000, 3)
    event_id = f"EVT-{uuid.uuid4().hex[:10].upper()}"
    created_at = utc_now_iso()

    findings_bundle = {
        "findings": findings,
        "semantic_matches": inspection.semantic_matches,
        "decoded_payloads": inspection.decoded_payloads,
        "flags": inspection.flags,
        "matched_policies": matched_policies,
        "session_projected_risk": session_projected_risk,
        "session_budget": agent_budget,
    }

    conn.execute(
        """
        INSERT INTO telemetry_events (
            id, agent_id, session_id, tool_name, raw_prompt, raw_args,
            sanitized_prompt, sanitized_args, risk_score, decision,
            matched_policy_id, findings_json, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            agent_id,
            session_id,
            tool_name,
            prompt,
            args_text,
            inspection.sanitized_prompt,
            inspection.sanitized_args,
            risk_score,
            decision,
            matched_policy_id,
            json.dumps(findings_bundle, ensure_ascii=False),
            latency_ms,
            created_at,
        ),
    )

    hitl_item: dict[str, Any] | None = None
    if decision == "REQUIRE_HITL":
        hitl_id = f"HITL-{uuid.uuid4().hex[:8].upper()}"
        reason_parts = [f["title"] for f in findings[:3]] or ["Policy requires human review"]
        reason = "; ".join(reason_parts)
        conn.execute(
            """
            INSERT INTO hitl_queue (
                id, event_id, agent_id, tool_name, risk_score, reason, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (hitl_id, event_id, agent_id, tool_name, risk_score, reason, created_at),
        )
        hitl_item = {
            "id": hitl_id,
            "event_id": event_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "risk_score": risk_score,
            "reason": reason,
            "status": "PENDING",
            "created_at": created_at,
        }

    conn.commit()

    ledger_block = append_block(
        conn=conn,
        event_type="FIREWALL_DECISION",
        ref_id=event_id,
        actor=agent_id,
        summary=f"{decision} {tool_name} (risk={risk_score}/100)",
        payload={
            "event_id": event_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "risk_score": risk_score,
            "decision": decision,
            "matched_policy_id": matched_policy_id,
            "finding_codes": [f["code"] for f in findings],
        },
    )

    result = {
        "event": {
            "id": event_id,
            "agent_id": agent_id,
            "agent_name": str(agent["name"]),
            "agent_role": str(agent["role"]),
            "session_id": session_id,
            "tool_name": tool_name,
            "raw_prompt": prompt,
            "raw_args": args_text,
            "sanitized_prompt": inspection.sanitized_prompt,
            "sanitized_args": inspection.sanitized_args,
            "risk_score": risk_score,
            "decision": decision,
            "matched_policy_id": matched_policy_id,
            "latency_ms": latency_ms,
            "created_at": created_at,
            "details": findings_bundle,
        },
        "hitl_item": hitl_item,
        "ledger_block": ledger_block,
    }

    if on_event is not None:
        on_event({"type": "inspection", "payload": result})

    return result


def resolve_hitl_item(
    conn: sqlite3.Connection,
    hitl_id: str,
    resolution: str,
    reviewer_note: str = "",
    on_event: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Approve or reject a pending HITL item and seal the decision in the ledger."""
    norm_res = resolution.strip().upper()
    if norm_res not in ("APPROVED", "REJECTED"):
        raise ValueError("Resolution must be APPROVED or REJECTED.")

    row = conn.execute("SELECT * FROM hitl_queue WHERE id = ?", (hitl_id,)).fetchone()
    if row is None:
        raise KeyError(f"HITL item not found: {hitl_id}")
    if row["status"] != "PENDING":
        raise ValueError(f"HITL item {hitl_id} is already {row['status']}.")

    resolved_at = utc_now_iso()
    note = reviewer_note.strip() or (
        "Authorized by security operator" if norm_res == "APPROVED" else "Denied by security operator"
    )
    conn.execute(
        """
        UPDATE hitl_queue
        SET status = ?, reviewer_note = ?, resolved_at = ?
        WHERE id = ?
        """,
        (norm_res, note, resolved_at, hitl_id),
    )
    conn.commit()

    ledger_block = append_block(
        conn=conn,
        event_type="HITL_RESOLUTION",
        ref_id=hitl_id,
        actor="human-security-officer",
        summary=f"HITL {norm_res} for {row['agent_id']}::{row['tool_name']}",
        payload={
            "hitl_id": hitl_id,
            "event_id": str(row["event_id"]),
            "agent_id": str(row["agent_id"]),
            "tool_name": str(row["tool_name"]),
            "resolution": norm_res,
            "reviewer_note": note,
            "resolved_at": resolved_at,
        },
    )

    updated = dict(
        conn.execute("SELECT * FROM hitl_queue WHERE id = ?", (hitl_id,)).fetchone()
    )
    response = {"hitl_item": updated, "ledger_block": ledger_block}
    if on_event is not None:
        on_event({"type": "hitl_resolved", "payload": response})
    return response
