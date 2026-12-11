"""Threaded HTTP REST API, SSE real-time stream, and static frontend server."""

from __future__ import annotations

import json
import mimetypes
import queue
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from backend.config import APP_NAME, APP_VERSION, FRONTEND_DIR
from backend.crypto_ledger import (
    append_block,
    restore_tamper_demo,
    simulate_tamper,
    verify_ledger,
)
from backend.database import db_session, init_schema, utc_now_iso
from backend.policy_engine import evaluate_and_enforce, resolve_hitl_item
from backend.security_engine import SemanticThreatIndex
from backend.seed import DEMO_SCENARIOS, seed_database_if_empty


class AppContext:
    """Shared application state for HTTP request handlers."""

    def __init__(self, db_path: Path, frontend_dir: Path = FRONTEND_DIR) -> None:
        self.db_path = db_path
        self.frontend_dir = frontend_dir
        self.start_time = time.time()
        self._sse_lock = threading.Lock()
        self._sse_clients: list[queue.Queue[str]] = []
        self._index_lock = threading.Lock()

        with db_session(self.db_path) as conn:
            init_schema(conn)
            self.semantic_index: SemanticThreatIndex = seed_database_if_empty(conn)

    def reload_semantic_index(self) -> None:
        """Rebuild the TF-IDF threat signature index from SQLite."""
        with self._index_lock, db_session(self.db_path) as conn:
            sigs = [dict(r) for r in conn.execute("SELECT * FROM attack_signatures").fetchall()]
            self.semantic_index.rebuild(sigs)

    def register_sse_client(self) -> queue.Queue[str]:
        """Register a new Server-Sent Events subscriber queue."""
        q: queue.Queue[str] = queue.Queue(maxsize=64)
        with self._sse_lock:
            self._sse_clients.append(q)
        return q

    def unregister_sse_client(self, q: queue.Queue[str]) -> None:
        """Remove a disconnected SSE subscriber queue."""
        with self._sse_lock:
            if q in self._sse_clients:
                self._sse_clients.remove(q)

    def broadcast(self, message: dict[str, Any]) -> None:
        """Publish a JSON event to all connected SSE clients."""
        serialized = json.dumps(message, ensure_ascii=False)
        with self._sse_lock:
            dead: list[queue.Queue[str]] = []
            for client_q in self._sse_clients:
                try:
                    client_q.put_nowait(serialized)
                except queue.Full:
                    dead.append(client_q)
            for d in dead:
                self._sse_clients.remove(d)


def _row_to_event(row: Any) -> dict[str, Any]:
    """Convert a telemetry_events row with joined agent fields to API JSON."""
    data = dict(row)
    raw_findings = data.pop("findings_json", "{}")
    try:
        data["details"] = json.loads(raw_findings)
    except json.JSONDecodeError:
        data["details"] = {}
    return data


def _build_dashboard_payload(ctx: AppContext) -> dict[str, Any]:
    """Compute live KPIs, distributions, agent status, and ledger summary."""
    with db_session(ctx.db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                COALESCE(AVG(risk_score), 0) AS avg_risk,
                COALESCE(AVG(latency_ms), 0) AS avg_latency,
                SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS blocked_count,
                SUM(CASE WHEN decision = 'REQUIRE_HITL' THEN 1 ELSE 0 END) AS hitl_count,
                SUM(CASE WHEN decision = 'REDACT_AND_ALLOW' THEN 1 ELSE 0 END) AS redacted_count,
                SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed_count
            FROM telemetry_events
            """
        ).fetchone()

        pending_hitl = conn.execute(
            "SELECT COUNT(*) FROM hitl_queue WHERE status = 'PENDING'"
        ).fetchone()[0]

        agents = []
        for ag in conn.execute("SELECT * FROM agents ORDER BY id ASC").fetchall():
            item = dict(ag)
            item["allowed_tools"] = json.loads(item["allowed_tools"])
            ag_stats = conn.execute(
                "SELECT COUNT(*) AS calls, COALESCE(AVG(risk_score), 0) AS avg_risk "
                "FROM telemetry_events WHERE agent_id = ?",
                (item["id"],),
            ).fetchone()
            item["total_calls"] = int(ag_stats["calls"])
            item["avg_risk"] = round(float(ag_stats["avg_risk"]), 1)
            agents.append(item)

        recent_rows = conn.execute(
            """
            SELECT te.*, a.name AS agent_name, a.role AS agent_role
            FROM telemetry_events te
            JOIN agents a ON a.id = te.agent_id
            ORDER BY te.created_at DESC
            LIMIT 20
            """
        ).fetchall()
        recent_events = [_row_to_event(r) for r in recent_rows]

        # Count finding categories across all events for real analytics chart
        all_findings_rows = conn.execute("SELECT findings_json FROM telemetry_events").fetchall()
        layer_counts: dict[str, int] = {}
        for r in all_findings_rows:
            try:
                bundle = json.loads(r["findings_json"])
                for f in bundle.get("findings", []):
                    layer = str(f.get("layer", "OTHER"))
                    layer_counts[layer] = layer_counts.get(layer, 0) + 1
            except json.JSONDecodeError:
                continue

        ledger_status = verify_ledger(conn)

    total_events = int(totals["total_events"] or 0)
    blocked = int(totals["blocked_count"] or 0)
    block_rate = round((blocked / total_events) * 100, 1) if total_events > 0 else 0.0

    return {
        "app": {"name": APP_NAME, "version": APP_VERSION, "uptime_s": round(time.time() - ctx.start_time, 1)},
        "kpis": {
            "total_events": total_events,
            "blocked_count": blocked,
            "hitl_triggered_count": int(totals["hitl_count"] or 0),
            "redacted_count": int(totals["redacted_count"] or 0),
            "allowed_count": int(totals["allowed_count"] or 0),
            "block_rate_pct": block_rate,
            "avg_risk_score": round(float(totals["avg_risk"] or 0), 1),
            "avg_latency_ms": round(float(totals["avg_latency"] or 0), 2),
            "pending_hitl": int(pending_hitl),
        },
        "layer_breakdown": layer_counts,
        "agents": agents,
        "recent_events": recent_events,
        "ledger_status": ledger_status,
    }


def make_handler(ctx: AppContext) -> type[BaseHTTPRequestHandler]:
    """Create a request handler class bound to the shared AppContext."""

    class AegisRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default noisy stderr logging; errors still surface explicitly.
            return

        def _send_json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            if length > 1_048_576:
                raise ValueError("Payload exceeds 1 MB limit.")
            raw = self.rfile.read(length).decode("utf-8")
            if not raw.strip():
                return {}
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("JSON request body must be an object.")
            return parsed

        def _serve_static(self, req_path: str) -> None:
            rel = "index.html" if req_path in ("/", "") else req_path.lstrip("/")
            candidate = (ctx.frontend_dir / rel).resolve()
            frontend_root = ctx.frontend_dir.resolve()
            if not str(candidate).startswith(str(frontend_root)) or not candidate.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Resource not found: {req_path}"})
                return

            mime_type, _ = mimetypes.guess_type(str(candidate))
            content_type = mime_type or "application/octet-stream"
            if content_type.startswith("text/") or content_type == "application/javascript":
                content_type += "; charset=utf-8"

            data = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _handle_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            client_q = ctx.register_sse_client()
            try:
                hello = json.dumps({"type": "connected", "ts": utc_now_iso()})
                self.wfile.write(f"data: {hello}\n\n".encode("utf-8"))
                self.wfile.flush()
                while True:
                    try:
                        msg = client_q.get(timeout=15.0)
                        self.wfile.write(f"data: {msg}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                ctx.unregister_sse_client(client_q)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                if path == "/api/stream":
                    self._handle_sse()
                    return

                if path == "/api/health":
                    with db_session(ctx.db_path) as conn:
                        ledger = verify_ledger(conn)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "ok",
                            "app": APP_NAME,
                            "version": APP_VERSION,
                            "ledger_valid": ledger["valid"],
                            "total_blocks": ledger["total_blocks"],
                        },
                    )
                    return

                if path == "/api/dashboard":
                    self._send_json(HTTPStatus.OK, _build_dashboard_payload(ctx))
                    return

                if path == "/api/scenarios":
                    self._send_json(HTTPStatus.OK, {"scenarios": DEMO_SCENARIOS})
                    return

                if path == "/api/events":
                    limit = min(int(qs.get("limit", ["50"])[0]), 200)
                    decision_filter = qs.get("decision", [""])[0].strip().upper()
                    agent_filter = qs.get("agent_id", [""])[0].strip()

                    clauses: list[str] = []
                    params: list[Any] = []
                    if decision_filter:
                        clauses.append("te.decision = ?")
                        params.append(decision_filter)
                    if agent_filter:
                        clauses.append("te.agent_id = ?")
                        params.append(agent_filter)

                    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                    params.append(limit)
                    with db_session(ctx.db_path) as conn:
                        rows = conn.execute(
                            f"""
                            SELECT te.*, a.name AS agent_name, a.role AS agent_role
                            FROM telemetry_events te
                            JOIN agents a ON a.id = te.agent_id
                            {where_sql}
                            ORDER BY te.created_at DESC
                            LIMIT ?
                            """,
                            params,
                        ).fetchall()
                    self._send_json(HTTPStatus.OK, {"events": [_row_to_event(r) for r in rows]})
                    return

                if path == "/api/hitl":
                    with db_session(ctx.db_path) as conn:
                        rows = conn.execute(
                            """
                            SELECT h.*, a.name AS agent_name, te.raw_prompt, te.sanitized_args, te.findings_json
                            FROM hitl_queue h
                            JOIN agents a ON a.id = h.agent_id
                            JOIN telemetry_events te ON te.id = h.event_id
                            ORDER BY
                                CASE WHEN h.status = 'PENDING' THEN 0 ELSE 1 END,
                                h.created_at DESC
                            """
                        ).fetchall()
                    items = []
                    for r in rows:
                        d = dict(r)
                        try:
                            d["details"] = json.loads(d.pop("findings_json", "{}"))
                        except json.JSONDecodeError:
                            d["details"] = {}
                        items.append(d)
                    self._send_json(HTTPStatus.OK, {"items": items})
                    return

                if path == "/api/policies":
                    with db_session(ctx.db_path) as conn:
                        rows = conn.execute(
                            "SELECT * FROM policies ORDER BY priority ASC, id ASC"
                        ).fetchall()
                    self._send_json(HTTPStatus.OK, {"policies": [dict(r) for r in rows]})
                    return

                if path == "/api/signatures":
                    with db_session(ctx.db_path) as conn:
                        rows = conn.execute(
                            "SELECT * FROM attack_signatures ORDER BY severity DESC, id ASC"
                        ).fetchall()
                    self._send_json(HTTPStatus.OK, {"signatures": [dict(r) for r in rows]})
                    return

                if path == "/api/ledger":
                    with db_session(ctx.db_path) as conn:
                        rows = conn.execute(
                            "SELECT * FROM audit_ledger ORDER BY seq_no DESC LIMIT 100"
                        ).fetchall()
                        verification = verify_ledger(conn)
                    blocks = []
                    for r in rows:
                        b = dict(r)
                        try:
                            b["payload"] = json.loads(b.pop("payload_json", "{}"))
                        except json.JSONDecodeError:
                            b["payload"] = {}
                        blocks.append(b)
                    self._send_json(
                        HTTPStatus.OK,
                        {"blocks": blocks, "verification": verification},
                    )
                    return

                if path == "/api/ledger/verify":
                    with db_session(ctx.db_path) as conn:
                        result = verify_ledger(conn)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path == "/api/export/audit-report":
                    dashboard = _build_dashboard_payload(ctx)
                    with db_session(ctx.db_path) as conn:
                        blocks = [
                            dict(r)
                            for r in conn.execute(
                                "SELECT seq_no, block_id, event_type, ref_id, actor, summary, payload_hash, prev_hash, block_hash, merkle_root, created_at FROM audit_ledger ORDER BY seq_no ASC"
                            ).fetchall()
                        ]
                        policies = [
                            dict(r)
                            for r in conn.execute("SELECT * FROM policies ORDER BY priority ASC").fetchall()
                        ]
                    report = {
                        "report_title": "AegisMesh Zero-Trust AI Governance & Cryptographic Audit Report",
                        "generated_at": utc_now_iso(),
                        "summary": dashboard["kpis"],
                        "ledger_verification": dashboard["ledger_status"],
                        "active_policies": policies,
                        "cryptographic_ledger": blocks,
                    }
                    self._send_json(
                        HTTPStatus.OK,
                        report,
                        extra_headers={
                            "Content-Disposition": 'attachment; filename="aegismesh-audit-report.json"'
                        },
                    )
                    return

                if not path.startswith("/api/"):
                    self._serve_static(path)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()

                if path == "/api/inspect":
                    agent_id = str(body.get("agent_id", "")).strip()
                    session_id = str(body.get("session_id", "")).strip() or f"sess-{uuid.uuid4().hex[:8]}"
                    tool_name = str(body.get("tool_name", "")).strip()
                    prompt = str(body.get("prompt", ""))
                    args_raw = body.get("args", "")
                    args_text = (
                        args_raw
                        if isinstance(args_raw, str)
                        else json.dumps(args_raw, ensure_ascii=False)
                    )

                    if not agent_id or not tool_name:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "Both 'agent_id' and 'tool_name' are required."},
                        )
                        return

                    with db_session(ctx.db_path) as conn:
                        result = evaluate_and_enforce(
                            conn=conn,
                            semantic_index=ctx.semantic_index,
                            agent_id=agent_id,
                            session_id=session_id,
                            tool_name=tool_name,
                            prompt=prompt,
                            args_text=args_text,
                            on_event=ctx.broadcast,
                        )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path.startswith("/api/hitl/") and path.endswith("/resolve"):
                    parts = [p for p in path.split("/") if p]
                    if len(parts) != 4:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Invalid HITL resolve path."})
                        return
                    hitl_id = parts[2]
                    resolution = str(body.get("resolution", ""))
                    note = str(body.get("reviewer_note", ""))
                    with db_session(ctx.db_path) as conn:
                        result = resolve_hitl_item(
                            conn=conn,
                            hitl_id=hitl_id,
                            resolution=resolution,
                            reviewer_note=note,
                            on_event=ctx.broadcast,
                        )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path == "/api/policies":
                    name = str(body.get("name", "")).strip()
                    description = str(body.get("description", "")).strip() or "Custom zero-trust guardrail policy"
                    agent_role = str(body.get("agent_role", "*")).strip() or "*"
                    tool_pattern = str(body.get("tool_pattern", "*")).strip() or "*"
                    condition_type = str(body.get("condition_type", "risk_threshold")).strip()
                    threshold = int(body.get("threshold", 50))
                    action = str(body.get("action", "REQUIRE_HITL")).strip().upper()
                    priority = int(body.get("priority", 45))

                    valid_conds = {
                        "risk_threshold",
                        "injection_detected",
                        "pii_detected",
                        "exfiltration_risk",
                        "destructive_ops",
                        "obfuscation_detected",
                        "restricted_tool",
                    }
                    valid_actions = {"ALLOW", "REDACT_AND_ALLOW", "REQUIRE_HITL", "BLOCK"}
                    if not name or condition_type not in valid_conds or action not in valid_actions:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "Invalid policy fields (name, condition_type, or action)."},
                        )
                        return

                    pol_id = f"POL-{uuid.uuid4().hex[:6].upper()}"
                    now = utc_now_iso()
                    with db_session(ctx.db_path) as conn:
                        conn.execute(
                            """
                            INSERT INTO policies (
                                id, name, description, agent_role, tool_pattern,
                                condition_type, threshold, action, priority, enabled, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                            """,
                            (
                                pol_id,
                                name,
                                description,
                                agent_role,
                                tool_pattern,
                                condition_type,
                                threshold,
                                action,
                                priority,
                                now,
                            ),
                        )
                        conn.commit()
                        block = append_block(
                            conn=conn,
                            event_type="POLICY_CHANGE",
                            ref_id=pol_id,
                            actor="security-admin",
                            summary=f"Created policy {pol_id}: {name} -> {action}",
                            payload={
                                "policy_id": pol_id,
                                "name": name,
                                "condition_type": condition_type,
                                "action": action,
                                "priority": priority,
                            },
                        )
                        created = dict(
                            conn.execute("SELECT * FROM policies WHERE id = ?", (pol_id,)).fetchone()
                        )
                    ctx.broadcast({"type": "policy_updated", "payload": created})
                    self._send_json(HTTPStatus.CREATED, {"policy": created, "ledger_block": block})
                    return

                if path == "/api/signatures":
                    category = str(body.get("category", "prompt_injection")).strip()
                    label = str(body.get("label", "")).strip()
                    pattern_text = str(body.get("pattern_text", "")).strip()
                    severity = max(1, min(100, int(body.get("severity", 85))))
                    if not label or not pattern_text:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "Both 'label' and 'pattern_text' are required."},
                        )
                        return

                    sig_id = f"SIG-{uuid.uuid4().hex[:6].upper()}"
                    now = utc_now_iso()
                    with db_session(ctx.db_path) as conn:
                        conn.execute(
                            """
                            INSERT INTO attack_signatures (id, category, label, pattern_text, severity, created_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (sig_id, category, label, pattern_text, severity, now),
                        )
                        conn.commit()
                        block = append_block(
                            conn=conn,
                            event_type="SIGNATURE_ADDED",
                            ref_id=sig_id,
                            actor="threat-intel-operator",
                            summary=f"Added TF-IDF threat vector {sig_id}: {label}",
                            payload={"sig_id": sig_id, "category": category, "label": label, "severity": severity},
                        )
                        created = dict(
                            conn.execute("SELECT * FROM attack_signatures WHERE id = ?", (sig_id,)).fetchone()
                        )
                    ctx.reload_semantic_index()
                    self._send_json(HTTPStatus.CREATED, {"signature": created, "ledger_block": block})
                    return

                if path == "/api/ledger/tamper-demo":
                    seq_no = body.get("seq_no")
                    with db_session(ctx.db_path) as conn:
                        res = simulate_tamper(conn, int(seq_no) if seq_no is not None else None)
                    ctx.broadcast({"type": "ledger_changed", "payload": res["verification"]})
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/ledger/restore-demo":
                    with db_session(ctx.db_path) as conn:
                        res = restore_tamper_demo(conn)
                    ctx.broadcast({"type": "ledger_changed", "payload": res["verification"]})
                    self._send_json(HTTPStatus.OK, res)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_PATCH(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
                if path.startswith("/api/policies/"):
                    pol_id = path.split("/")[-1]
                    with db_session(ctx.db_path) as conn:
                        existing = conn.execute(
                            "SELECT * FROM policies WHERE id = ?", (pol_id,)
                        ).fetchone()
                        if existing is None:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Policy not found: {pol_id}"})
                            return

                        enabled = int(bool(body["enabled"])) if "enabled" in body else int(existing["enabled"])
                        action = str(body.get("action", existing["action"])).upper()
                        priority = int(body.get("priority", existing["priority"]))
                        threshold = int(body.get("threshold", existing["threshold"]))

                        if action not in ("ALLOW", "REDACT_AND_ALLOW", "REQUIRE_HITL", "BLOCK"):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid policy action."})
                            return

                        conn.execute(
                            "UPDATE policies SET enabled = ?, action = ?, priority = ?, threshold = ? WHERE id = ?",
                            (enabled, action, priority, threshold, pol_id),
                        )
                        conn.commit()
                        updated = dict(
                            conn.execute("SELECT * FROM policies WHERE id = ?", (pol_id,)).fetchone()
                        )
                        block = append_block(
                            conn=conn,
                            event_type="POLICY_CHANGE",
                            ref_id=pol_id,
                            actor="security-admin",
                            summary=f"Updated policy {pol_id} (enabled={bool(enabled)}, action={action})",
                            payload={"policy_id": pol_id, "enabled": bool(enabled), "action": action, "priority": priority},
                        )
                    ctx.broadcast({"type": "policy_updated", "payload": updated})
                    self._send_json(HTTPStatus.OK, {"policy": updated, "ledger_block": block})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    return AegisRequestHandler


def create_server(
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 8080,
    frontend_dir: Path = FRONTEND_DIR,
) -> tuple[ThreadingHTTPServer, AppContext]:
    """Instantiate the threaded HTTP server and application context."""
    ctx = AppContext(db_path=db_path, frontend_dir=frontend_dir)
    handler_cls = make_handler(ctx)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server, ctx
