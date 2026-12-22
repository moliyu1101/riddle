"""Bidirectional Riddle 1.0 MCP Server (JSON-RPC 2.0 over stdio and HTTP).

Allows external IDE agents (Claude Code / Cursor / Windsurf) to launch Mandate
tasks, inspect Swarm status, check Attention Inbox, read Evidence Graph, and
fetch strictly verified findings.

Stdio usage:
    python -m app.mcp_server.server
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response

from app.evidence_graph.graph import EvidenceGraph
from app.reporting.sarif_export import export_task_sarif
from app.superagent.inbox import build_attention_inbox
from app.superagent.router import launch_mandate_task
from app.swarm.board import SwarmBoard
from app.swarm.engine import SwarmEngine

router = APIRouter(prefix="/mcp", tags=["mcp-server-1.0"])


def _verify_mcp_auth(request: Request) -> None:
    """Enforce Bearer / X-Riddle-MCP-Token when RIDDLE_MCP_SERVER_TOKEN is configured."""
    expected = os.environ.get("RIDDLE_MCP_SERVER_TOKEN", "").strip()
    if not expected:
        return
    auth_hdr = request.headers.get("authorization", "").strip()
    bearer = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
    alt_hdr = request.headers.get("x-riddle-mcp-token", "").strip()
    if bearer == expected or alt_hdr == expected:
        return
    raise HTTPException(status_code=401, detail="MCP server token required or invalid")


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "riddle_launch_mandate",
        "description": "Launch a zero-role Riddle 1.0 Super-Agent × Swarm task from a minimal Goal + Mandate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal": {"type": "string"},
                "targets": {"type": "array", "items": {"type": "string"}},
                "forbidden_actions": {"type": "array", "items": {"type": "string"}},
                "auto_start": {"type": "boolean"},
            },
            "required": ["targets"],
        },
    },
    {
        "name": "riddle_swarm_status",
        "description": "Inspect live Swarm Bees, Tickets, Pheromone Signals, and Mandate budget.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
        },
    },
    {
        "name": "riddle_attention_inbox",
        "description": "Fetch Attention Inbox (boundary approvals, blocked items, verified deliverables).",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
        },
    },
    {
        "name": "riddle_list_verified_findings",
        "description": "List strictly reproduced & independently confirmed findings.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}, "limit": {"type": "integer"}},
        },
    },
    {
        "name": "riddle_evidence_graph",
        "description": "Read Revision-Aware Evidence Graph facts and zero-plaintext Capabilities for a task.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
    {
        "name": "riddle_approve_intercept",
        "description": "Approve or deny a pending boundary intercept request from an external IDE agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "item_id": {"type": "string"},
                "decision": {"type": "string", "enum": ["approve", "deny"]},
                "note": {"type": "string"},
            },
            "required": ["item_id", "decision"],
        },
    },
    {
        "name": "riddle_inject_directive",
        "description": "Broadcast a live DirectiveBroadcast pheromone to steer an active Swarm task.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "directive": {"type": "string"},
                "host": {"type": "string"},
                "ttl_seconds": {"type": "integer"},
            },
            "required": ["task_id", "directive"],
        },
    },
    {
        "name": "riddle_get_sarif",
        "description": "Export a task's verified findings as a standard SARIF 2.1.0 JSON report.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
]


async def _dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "riddle_launch_mandate":
        return await launch_mandate_task(
            goal=str(args.get("goal") or "MCP-triggered autonomous assessment"),
            targets=list(args.get("targets") or []),
            forbidden_actions=list(args.get("forbidden_actions") or []),
            auto_start=bool(args.get("auto_start", False)),
            actor="mcp_client",
        )
    if name == "riddle_swarm_status":
        return SwarmEngine().overview(task_id=str(args.get("task_id") or ""))
    if name == "riddle_attention_inbox":
        return build_attention_inbox(task_id=str(args.get("task_id") or "") or None)
    if name == "riddle_list_verified_findings":
        inbox = build_attention_inbox(
            task_id=str(args.get("task_id") or "") or None,
            limit=int(args.get("limit") or 30),
        )
        return {"count": len(inbox["verified_deliverables"]), "items": inbox["verified_deliverables"]}
    if name == "riddle_evidence_graph":
        tid = str(args.get("task_id") or "").strip()
        if not tid:
            raise ValueError("task_id is required")
        return EvidenceGraph().snapshot(tid)
    if name == "riddle_approve_intercept":
        item_id = str(args.get("item_id") or "").strip()
        decision = str(args.get("decision") or "").strip().lower()
        if not item_id or decision not in ("approve", "deny"):
            raise ValueError("item_id and decision (approve|deny) are required")
        from app.api.v1.autonomy import ApprovalDecisionBody, decide_approval

        res = await decide_approval(
            ApprovalDecisionBody(
                source="intercept",
                item_id=item_id,
                decision=decision,
                note=str(args.get("note") or ""),
                actor="mcp_client",
            )
        )
        return res if isinstance(res, dict) else {"ok": True, "item_id": item_id, "decision": decision}
    if name == "riddle_inject_directive":
        tid = str(args.get("task_id") or "").strip()
        directive = str(args.get("directive") or "").strip()
        if not tid or not directive:
            raise ValueError("task_id and directive are required")
        sig = SwarmBoard().publish_signal(
            task_id=tid,
            kind="DirectiveBroadcast",
            payload={"directive": directive, "source": "mcp_client"},
            host=str(args.get("host") or ""),
            source_bee_id="mcp_client",
            ttl_seconds=int(args.get("ttl_seconds") or 600),
        )
        return {"ok": True, "signal": sig.to_dict()}
    if name == "riddle_get_sarif":
        tid = str(args.get("task_id") or "").strip()
        if not tid:
            raise ValueError("task_id is required")
        return export_task_sarif(tid)
    raise ValueError(f"Unknown MCP tool: {name}")


SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-03-26", "2024-11-05")


async def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    is_notification = "id" not in msg
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # Strict JSON-RPC 2.0 notification rule: notifications NEVER receive a response frame
    if is_notification or method.startswith("notifications/"):
        return None

    try:
        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or "").strip()
            negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "serverInfo": {"name": "riddle-1.0-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
        if method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            data = await _dispatch_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                    "structuredContent": data,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32000, "message": f"{type(exc).__name__}: {exc}"},
        }


@router.post("")
async def mcp_http_endpoint(request: Request) -> Response:
    _verify_mcp_auth(request)
    body = await request.json()
    resp = await handle_jsonrpc_message(body if isinstance(body, dict) else {})
    if resp is None:
        return Response(status_code=204)
    return Response(content=json.dumps(resp, ensure_ascii=False), media_type="application/json")


@router.get("/tools")
def mcp_tools_list(request: Request) -> dict[str, Any]:
    _verify_mcp_auth(request)
    return {
        "server": "riddle-1.0-mcp",
        "version": "1.0.0",
        "auth_enabled": bool(os.environ.get("RIDDLE_MCP_SERVER_TOKEN", "").strip()),
        "tools": MCP_TOOLS,
    }


def _run_stdio() -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except Exception:
            continue
        resp = asyncio.run(handle_jsonrpc_message(msg))
        if resp is None:
            continue
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run_stdio())
