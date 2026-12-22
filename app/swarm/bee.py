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
    tokens_source: str = "measured"  # measured | estimated
    elapsed_ms: int = 0
    recalled_experience_ids: list[str] = field(default_factory=list)
    recalled_positive_ids: list[str] = field(default_factory=list)
    recalled_negative_ids: list[str] = field(default_factory=list)
    adopted_experience_ids: list[str] = field(default_factory=list)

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
            "tokens_source": self.tokens_source,
            "elapsed_ms": self.elapsed_ms,
            "recalled_experience_ids": self.recalled_experience_ids,
            "recalled_positive_ids": self.recalled_positive_ids,
            "recalled_negative_ids": self.recalled_negative_ids,
            "adopted_experience_ids": self.adopted_experience_ids,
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
        max_rounds: int | None = None,
        executor: Any = None,
        db_path: str | Path | None = None,
    ) -> None:
        from app.superagent.engine_policy import get_engine_policy

        self.llm = llm
        self.registry = registry
        self.task_id = str(task_id)
        self.parent_bee_id = str(parent_bee_id)
        self.depth = max(0, int(depth))
        self.db_path = db_path
        self.policy = get_engine_policy(db_path)
        eff_rounds = self.policy.max_rounds_per_bee if max_rounds is None else max_rounds
        self.max_rounds = max(1, min(int(eff_rounds or 12), 40))
        self.executor = executor
        self.board = SwarmBoard(db_path=db_path)
        self.fission = FissionGuard(db_path=db_path)
        self._last_recalled_exp_ids: list[str] = []
        self._last_recalled_pos_ids: list[str] = []
        self._last_recalled_neg_ids: list[str] = []

    def _recall_experiences_for_ticket(self, ticket: SwarmTicket) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Auto-recall precondition-checked positive playbooks and negative anti-patterns."""
        positives: list[dict[str, Any]] = []
        negatives: list[dict[str, Any]] = []
        try:
            from app.knowledge_memory.vector_store import VectorExperienceStore

            store = VectorExperienceStore(db_path=self.db_path)
            query = f"{ticket.kind} {ticket.title} {ticket.objective} {ticket.host} {ticket.target_url}".strip()
            ctx = dict(ticket.context or {})
            if ticket.host:
                ctx.setdefault("host", ticket.host)
            positives = store.recall_verified_experiences(
                query,
                ctx,
                top_k=3,
                require_preconditions=True,
                min_similarity=0.08,
                polarity="positive",
            )
            negatives = store.recall_verified_experiences(
                query,
                ctx,
                top_k=2,
                require_preconditions=False,
                min_similarity=0.08,
                polarity="negative",
            )
            self._last_recalled_pos_ids = [str(x["id"]) for x in positives if x.get("id")]
            self._last_recalled_neg_ids = [str(x["id"]) for x in negatives if x.get("id")]
            # Only positive recalled IDs participate in positive/negative reward credit
            self._last_recalled_exp_ids = list(self._last_recalled_pos_ids)
        except Exception:
            self._last_recalled_exp_ids = []
            self._last_recalled_pos_ids = []
            self._last_recalled_neg_ids = []
        return positives, negatives

    def _build_messages(self, ticket: SwarmTicket) -> list[dict[str, Any]]:
        from app.superagent.engine_policy import compose_bee_system_prompt, get_engine_policy

        pol = get_engine_policy(self.db_path)
        self.policy = pol
        sys_prompt = compose_bee_system_prompt(STATIC_BEE_SYSTEM_PROMPT, pol)
        try:
            from app.fusion.role_router import skill_index_block

            sk_idx = skill_index_block(max_chars=1200)
            if sk_idx:
                sys_prompt = f"{sys_prompt}\n\n{sk_idx}"
        except Exception:
            pass

        waf_alert = self.board.active_waf_throttle(self.task_id, ticket.host)
        caps = self.board.active_capabilities(self.task_id, limit=10)
        pos_exps, neg_exps = self._recall_experiences_for_ticket(ticket)
        dynamic_ctx = {
            "ticket_id": ticket.id,
            "kind": ticket.kind,
            "target_url": ticket.target_url,
            "host": ticket.host,
            "title": ticket.title,
            "objective": ticket.objective,
            "depth": ticket.depth,
            "reasoning_effort": pol.reasoning_effort,
            "context": ticket.context,
            "active_waf_throttle": waf_alert.to_dict() if waf_alert else None,
            "shared_capabilities": [c.payload for c in caps],
            "recalled_experiences": [
                {
                    "id": e["id"],
                    "kind": e.get("kind"),
                    "fingerprint": e.get("fingerprint"),
                    "method_summary": e.get("method_summary"),
                    "payload_template": e.get("payload_template"),
                    "reliability": e.get("reliability"),
                    "independent_eval_count": e.get("independent_eval_count", 0),
                    "preconditions_met": bool(e.get("preconditions_met", True)),
                    "unmet_preconditions": list(e.get("unmet_preconditions") or []),
                }
                for e in pos_exps
            ],
            "anti_patterns_to_avoid": [
                {
                    "id": e["id"],
                    "fingerprint": e.get("fingerprint"),
                    "method_summary": e.get("method_summary"),
                    "preconditions_met": bool(e.get("preconditions_met", True)),
                    "unmet_preconditions": list(e.get("unmet_preconditions") or []),
                }
                for e in neg_exps
            ],
        }
        return [
            {"role": "system", "content": sys_prompt},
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
        tokens_source = "measured"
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
                    tokens_source = "estimated"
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
                        # Forced parallel local+online vuln lookup on 60+ component signals (IIS/Tomcat/Serv-U etc.)
                        if isinstance(out, dict):
                            try:
                                from app.agents.component_fingerprints import detect_component_signals
                                from app.fusion.vuln_lookup_engine import lookup_component_vulns

                                seen_comps = getattr(self, "_seen_vuln_components", None)
                                if seen_comps is None:
                                    seen_comps = set()
                                    self._seen_vuln_components = seen_comps
                                hdrs = out.get("response_headers") if isinstance(out.get("response_headers"), dict) else None
                                txt = " ".join(str(out.get(k) or "")[:8000] for k in ("body", "output", "title", "banner", "stdout"))
                                sigs = detect_component_signals(txt, headers=hdrs, url=str(out.get("url") or ticket.target_url or ""))
                                new_sigs = [s for s in sigs if f"{s['id']}:{s.get('version', '')}" not in seen_comps]
                                if new_sigs:
                                    for s in new_sigs:
                                        seen_comps.add(f"{s['id']}:{s.get('version', '')}")
                                    vl = lookup_component_vulns(new_sigs, online=True, db_path=self.db_path, timeout=3.5)
                                    if vl.get("injected_directive"):
                                        out["vuln_intel_trigger"] = {
                                            "components": vl["components"],
                                            "total_cve_count": vl["total_cve_count"],
                                            "eol_warnings": vl["eol_warnings"],
                                            "latest_disclosures": vl["latest_disclosures"][:8],
                                            "verification_references": vl["verification_references"][:6],
                                            "directive": vl["injected_directive"],
                                        }
                            except Exception:
                                pass
                        messages.append({
                            "role": "tool",
                            "tool_call_id": str(tc.get("id") or f"call_{rnd}"),
                            "name": tname,
                            "content": json.dumps(out, ensure_ascii=False)[:8000],
                        })
                    continue

                parsed = self._parse_final_json(str(content or ""))
                final_status = str(parsed.get("status") or "protocol_error")
                elapsed = int((time.perf_counter() - t0) * 1000)
                update_bee_heartbeat(
                    active_bee_id,
                    state="completed" if final_status in ("done", "blocked", "failed") else "error",
                    focus=parsed.get("summary") or final_status,
                    rounds_used=rounds_used,
                    tokens_used=tokens_used,
                    db_path=self.db_path,
                )
                return SwarmBeeResult(
                    bee_id=active_bee_id,
                    ticket_id=ticket.id,
                    status=final_status,
                    summary=str(parsed.get("summary") or str(content or "")[:500]),
                    facts=list(parsed.get("facts") or []),
                    candidates=list(parsed.get("candidates") or []),
                    rounds_used=rounds_used,
                    tokens_used=tokens_used,
                    tokens_source=tokens_source,
                    elapsed_ms=elapsed,
                    recalled_experience_ids=list(self._last_recalled_exp_ids),
                    recalled_positive_ids=list(self._last_recalled_pos_ids),
                    recalled_negative_ids=list(self._last_recalled_neg_ids),
                    adopted_experience_ids=list(parsed.get("adopted_experience_ids") or []),
                )

            elapsed = int((time.perf_counter() - t0) * 1000)
            update_bee_heartbeat(active_bee_id, state="incomplete", focus="max_rounds_reached", rounds_used=rounds_used, tokens_used=tokens_used, db_path=self.db_path)
            return SwarmBeeResult(
                bee_id=active_bee_id,
                ticket_id=ticket.id,
                status="incomplete",
                summary=f"达到短周期上限 ({self.max_rounds} 轮)，尚未得出正式结论",
                rounds_used=rounds_used,
                tokens_used=tokens_used,
                tokens_source=tokens_source,
                elapsed_ms=elapsed,
                recalled_experience_ids=list(self._last_recalled_exp_ids),
                recalled_positive_ids=list(self._last_recalled_pos_ids),
                recalled_negative_ids=list(self._last_recalled_neg_ids),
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
                tokens_source=tokens_source,
                elapsed_ms=elapsed,
                recalled_experience_ids=list(self._last_recalled_exp_ids),
                recalled_positive_ids=list(self._last_recalled_pos_ids),
                recalled_negative_ids=list(self._last_recalled_neg_ids),
            )

    @staticmethod
    def _parse_final_json(text: str) -> dict[str, Any]:
        clean = text.strip()
        if clean.startswith("```"):
            clean = clean.strip("`")
            if clean.lower().startswith("json"):
                clean = clean[4:].strip()
        try:
            obj = json.loads(clean)
            if isinstance(obj, dict):
                raw_status = str(obj.get("status") or "").strip().lower()
                if raw_status not in ("done", "blocked", "failed"):
                    obj["status"] = "protocol_error"
                else:
                    obj["status"] = raw_status
                return obj
        except Exception:
            pass
        return {"status": "protocol_error", "summary": f"invalid_json_output: {text[:400]}", "facts": [], "candidates": []}
