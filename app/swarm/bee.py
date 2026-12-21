"""SwarmBee — homogeneous, role-free, short-horizon autonomous Swarm worker.

Every Bee has the exact same 12 composable atomic primitives and no fixed human
persona. Bees live for 8-20 rounds per ticket, emit pheromones to SwarmBoard,
respect WAF throttle alerts, and terminate cleanly to avoid context degradation.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.swarm.board import SwarmBoard
from app.swarm.fission import FissionGuard
from app.swarm.models import SwarmTicket
from app.tools.registry import ToolContext, ToolRegistry

STATIC_BEE_SYSTEM_PROMPT = (
    "你是 Riddle 1.0 蜂群中的同质通用工蜂（Swarm Bee，无固定人设）。\n"
    "你只绑定当前这一张 Ticket，使用提供的 12 个正交原子原语自主完成探索、验证或盲测复核：\n"
    "- 必须依据工具真实返回做判断，禁止臆测；\n"
    "- 发现新凭证/Token/签名器/内网路由立即通过 evidence_graph 注册为能力信息素；\n"
    "- 遇到高价值分支可通过 ticket_control 裂变子 Ticket；\n"
    "- 遇到 403/429 WAF 拦截自动发布限流信息素并降速；\n"
    "- 完成后返回严格 JSON：{status: done|blocked|failed, summary: '...', facts: [...], candidates: [...]}。"
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SwarmBeeResult:
    bee_id: str
    ticket_id: str
    status: str  # done | blocked | failed | error
    summary: str = ""
    facts: list[str] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    rounds_used: int = 0
    tokens_used: int = 0
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "bee_id": self.bee_id,
            "ticket_id": self.ticket_id,
            "status": self.status,
            "summary": self.summary,
            "facts": self.facts,
            "candidates": self.candidates,
            "rounds_used": self.rounds_used,
            "tokens_used": self.tokens_used,
            "elapsed_ms": self.elapsed_ms,
        }


def register_bee(
    task_id: str,
    *,
    parent_bee_id: str = "",
    ticket_id: str = "",
    depth: int = 0,
    focus: str = "",
    worker_host: str = "local",
    db_path: str | Path | None = None,
) -> str:
    ensure_schema_once(db_path)
    bee_id = f"bee_{uuid.uuid4().hex[:10]}"
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            INSERT INTO swarm_bees (
                id, task_id, parent_bee_id, ticket_id, depth, state, focus,
                rounds_used, tokens_used, last_tool_sig, repeat_tool_count,
                worker_host, heartbeat_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'running', ?, 0, 0, '', 0, ?, ?, ?, ?)
            """,
            (bee_id, str(task_id), str(parent_bee_id), str(ticket_id), max(0, int(depth)), str(focus)[:400], worker_host, now, now, now),
        )
    return bee_id


def update_bee_heartbeat(
    bee_id: str,
    *,
    state: str | None = None,
    focus: str | None = None,
    rounds_used: int | None = None,
    tokens_used: int | None = None,
    last_tool_sig: str | None = None,
    repeat_tool_count: int | None = None,
    db_path: str | Path | None = None,
) -> None:
    now = _now_iso()
    sets = ["heartbeat_at = ?", "updated_at = ?"]
    params: list[Any] = [now, now]
    if state is not None:
        sets.append("state = ?")
        params.append(state)
    if focus is not None:
        sets.append("focus = ?")
        params.append(str(focus)[:400])
    if rounds_used is not None:
        sets.append("rounds_used = ?")
        params.append(int(rounds_used))
    if tokens_used is not None:
        sets.append("tokens_used = ?")
        params.append(int(tokens_used))
    if last_tool_sig is not None:
        sets.append("last_tool_sig = ?")
        params.append(str(last_tool_sig)[:255])
    if repeat_tool_count is not None:
        sets.append("repeat_tool_count = ?")
        params.append(int(repeat_tool_count))
    params.append(str(bee_id))
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(f"UPDATE swarm_bees SET {', '.join(sets)} WHERE id = ?", params)


class SwarmBee:
    """Short-horizon homogeneous autonomous agent executing one SwarmTicket."""

    def __init__(
        self,
        llm: Any,
        registry: ToolRegistry,
        *,
        task_id: str,
        parent_bee_id: str = "",
        depth: int = 0,
        max_rounds: int = 12,
        executor: Any = None,
        db_path: str | Path | None = None,
    ) -> None:
        self.llm = llm
        self.registry = registry
        self.task_id = str(task_id)
        self.parent_bee_id = str(parent_bee_id)
        self.depth = max(0, int(depth))
        self.max_rounds = max(1, min(int(max_rounds or 12), 20))
        self.executor = executor
        self.db_path = db_path
        self.board = SwarmBoard(db_path=db_path)
        self.fission = FissionGuard(db_path=db_path)

    def _build_messages(self, ticket: SwarmTicket) -> list[dict[str, Any]]:
        waf_alert = self.board.active_waf_throttle(self.task_id, ticket.host)
        caps = self.board.active_capabilities(self.task_id, limit=10)
        dynamic_ctx = {
            "ticket_id": ticket.id,
            "kind": ticket.kind,
            "target_url": ticket.target_url,
            "host": ticket.host,
            "title": ticket.title,
            "objective": ticket.objective,
            "depth": ticket.depth,
            "context": ticket.context,
            "active_waf_throttle": waf_alert.to_dict() if waf_alert else None,
            "shared_capabilities": [c.payload for c in caps],
        }
        return [
            {"role": "system", "content": STATIC_BEE_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(dynamic_ctx, ensure_ascii=False, sort_keys=True)},
        ]

    def run(self, ticket: SwarmTicket, *, bee_id: str = "") -> SwarmBeeResult:
        t0 = time.perf_counter()
        active_bee_id = bee_id or register_bee(
            self.task_id,
            parent_bee_id=self.parent_bee_id,
            ticket_id=ticket.id,
            depth=self.depth,
            focus=ticket.title,
            db_path=self.db_path,
        )
        messages = self._build_messages(ticket)
        tools = self.registry.export_schemas()
        rounds_used = 0
        tokens_used = 0
        last_sig = ""
        repeat_count = 0

        try:
            for rnd in range(1, self.max_rounds + 1):
                rounds_used = rnd
                reply = self.llm.chat(messages=messages, tools=tools)
                usage = getattr(reply, "usage", None) or (reply.get("usage") if isinstance(reply, dict) else None) or {}
                step_tokens = int(usage.get("total_tokens") or 0) if isinstance(usage, dict) else 0
                if step_tokens <= 0:
                    step_tokens = 250
                tokens_used += step_tokens
                self.fission.record_token_usage(self.task_id, step_tokens)

                tcalls = getattr(reply, "tool_calls", None) or (reply.get("tool_calls") if isinstance(reply, dict) else None) or []
                content = getattr(reply, "content", None) if not isinstance(reply, dict) else reply.get("content")
                if tcalls:
                    messages.append({"role": "assistant", "content": content or "", "tool_calls": tcalls})
                    for tc in tcalls:
                        fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                        tname = str(fn.get("name") or "")
                        raw_args = fn.get("arguments") or "{}"
                        try:
                            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                        except Exception:
                            args = {}
                        sig = hashlib.sha1(f"{tname}:{json.dumps(args, sort_keys=True, ensure_ascii=False)}".encode()).hexdigest()[:16]
                        if sig == last_sig:
                            repeat_count += 1
                        else:
                            last_sig = sig
                            repeat_count = 0
                        update_bee_heartbeat(
                            active_bee_id,
                            focus=f"round {rnd}: {tname}",
                            rounds_used=rounds_used,
                            tokens_used=tokens_used,
                            last_tool_sig=sig,
                            repeat_tool_count=repeat_count,
                            db_path=self.db_path,
                        )
                        ctx = ToolContext(
                            tool_name=tname,
                            task_id=self.task_id,
                            worker_id=active_bee_id,
                            round_num=rnd,
                            executor=self.executor,
                            metadata={"bee_depth": self.depth, "ticket_id": ticket.id, "host": ticket.host},
                        )
                        out = self.registry.dispatch(tname, ctx, args)
                        messages.append({
                            "role": "tool",
                            "tool_call_id": str(tc.get("id") or f"call_{rnd}"),
                            "name": tname,
                            "content": json.dumps(out, ensure_ascii=False)[:8000],
                        })
                    continue

                parsed = self._parse_final_json(str(content or ""))
                elapsed = int((time.perf_counter() - t0) * 1000)
                update_bee_heartbeat(
                    active_bee_id,
                    state="completed",
                    focus=parsed.get("summary") or "completed",
                    rounds_used=rounds_used,
                    tokens_used=tokens_used,
                    db_path=self.db_path,
                )
                return SwarmBeeResult(
                    bee_id=active_bee_id,
                    ticket_id=ticket.id,
                    status=str(parsed.get("status") or "done"),
                    summary=str(parsed.get("summary") or str(content or "")[:500]),
                    facts=list(parsed.get("facts") or []),
                    candidates=list(parsed.get("candidates") or []),
                    rounds_used=rounds_used,
                    tokens_used=tokens_used,
                    elapsed_ms=elapsed,
                )

            elapsed = int((time.perf_counter() - t0) * 1000)
            update_bee_heartbeat(active_bee_id, state="completed", focus="max_rounds_reached", rounds_used=rounds_used, tokens_used=tokens_used, db_path=self.db_path)
            return SwarmBeeResult(
                bee_id=active_bee_id,
                ticket_id=ticket.id,
                status="done",
                summary=f"达到短周期上限 ({self.max_rounds} 轮)，自动收口",
                rounds_used=rounds_used,
                tokens_used=tokens_used,
                elapsed_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            update_bee_heartbeat(active_bee_id, state="terminated", focus=f"error:{type(exc).__name__}", rounds_used=rounds_used, tokens_used=tokens_used, db_path=self.db_path)
            return SwarmBeeResult(
                bee_id=active_bee_id,
                ticket_id=ticket.id,
                status="error",
                summary=f"{type(exc).__name__}: {exc}",
                rounds_used=rounds_used,
                tokens_used=tokens_used,
                elapsed_ms=elapsed,
            )

    @staticmethod
    def _parse_final_json(text: str) -> dict[str, Any]:
        clean = text.strip()
        if clean.startswith("```"):
            clean = clean.strip("`").lstrip("json").strip()
        try:
            obj = json.loads(clean)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
        return {"status": "done", "summary": text[:500], "facts": [], "candidates": []}
