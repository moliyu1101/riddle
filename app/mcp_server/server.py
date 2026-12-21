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
import sys
from typing import Any

from fastapi import APIRouter, Request

from app.evidence_graph.graph import EvidenceGraph
from app.superagent.inbox import build_attention_inbox
from app.superagent.router import launch_mandate_task
from app.swarm.engine import SwarmEngine

router = APIRouter(prefix="/mcp", tags=["mcp-server-1.0"])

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
    raise ValueError(f"Unknown MCP tool: {name}")


async def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any]:
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    try:
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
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
async def mcp_http_endpoint(request: Request) -> dict[str, Any]:
    body = await request.json()
    return await handle_jsonrpc_message(body if isinstance(body, dict) else {})


@router.get("/tools")
def mcp_tools_list() -> dict[str, Any]:
    return {"server": "riddle-1.0-mcp", "version": "1.0.0", "tools": MCP_TOOLS}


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
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run_stdio())
