"""Riddle 1.0 — 12 Composable Atomic Primitives for role-free Swarm Bees.

Collapses the legacy 95-tool overload into 12 orthogonal, deterministic primitives:
1. http_client      — single/batch/race/diff HTTP with zero-secret Identity Broker
2. browser_runtime  — Playwright interactive navigation + SPA XHR/GraphQL/WS contract harvest
3. sandbox_exec     — isolated shell/Python/Node execution in ContainerSandbox
4. oob_channel      — out-of-band callback token generation & assertion
5. code_analyzer    — AST/Semgrep whitebox taint, route/auth extraction & JS signer detection
6. asset_discover   — unified cyberspace recon, subdomain & fingerprint discovery
7. evidence_graph   — read/write/revise versioned facts & register Capabilities
8. memory_recall    — condition-checked semantic cross-engagement experience recall
9. ticket_control   — spawn child SwarmTickets (FissionGuard-checked), broadcast pheromones, or block
10. submit_candidate — submit candidate finding + VerificationSpec for Peer Blind Verification
11. mcp_invoke      — invoke external MCP server tools behind Prompt-Injection/Egress Firewall
12. task_control    — Super-Agent Router task lifecycle, Mandate updates & Attention Inbox
"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from app.tools.registry import (
    PromptInjectionFirewallMiddleware,
    ToolContext,
    ToolRegistry,
    ToolSpec,
    output_ledger_middleware,
    telemetry_middleware,
    truncation_middleware,
)

ATOMIC_PRIMITIVE_NAMES: tuple[str, ...] = (
    "asset_discover",
    "browser_runtime",
    "code_analyzer",
    "evidence_graph",
    "http_client",
    "mcp_invoke",
    "memory_recall",
    "oob_channel",
    "request_human_input",
    "sandbox_exec",
    "submit_candidate",
    "task_control",
    "ticket_control",
)


def _h_http_client(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    ex = ctx.executor
    if ex is None:
        return {"ok": False, "error": "executor_unavailable"}
    mode = str(args.get("mode") or "single").lower()
    if mode == "diff" and hasattr(ex, "diff_http_responses"):
        return ex.diff_http_responses(
            url=str(args.get("url") or ""),
            role_a=str(args.get("role_a") or ""),
            role_b=str(args.get("role_b") or ""),
            method=str(args.get("method") or "GET"),
        )
    if mode == "race":
        from app.capabilities.concurrency_check import run_concurrent_burst

        return run_concurrent_burst(
            url=str(args.get("url") or ""),
            method=str(args.get("method") or "POST"),
            count=int(args.get("count") or 8),
            headers=dict(args.get("headers") or {}),
            body=args.get("body"),
        )
    if hasattr(ex, "http_request"):
        return ex.http_request(
            url=str(args.get("url") or ""),
            method=str(args.get("method") or "GET"),
            headers=dict(args.get("headers") or {}),
            body=args.get("body"),
            session_role=str(args.get("session_role") or ""),
        )
    return {"ok": False, "error": "http_request_unavailable"}


def _h_browser_runtime(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    action = str(args.get("action") or "harvest").lower()
    if action == "harvest":
        from app.capabilities.browser_runtime import harvest_spa_contracts

        return harvest_spa_contracts(
            url=str(args.get("url") or ""),
            timeout_ms=int(args.get("timeout_ms") or 12000),
            task_id=ctx.task_id,
        )
    if ctx.executor is not None and hasattr(ctx.executor, "browser_action"):
        return ctx.executor.browser_action(**args)
    return {"ok": False, "error": "browser_runtime_unavailable"}


_STATS_LOCK = threading.Lock()
_PRIMITIVE_STATS: dict[str, dict[str, Any]] = {}


def _record_primitive_stat(name: str, ok: bool, elapsed_ms: int) -> None:
    with _STATS_LOCK:
        st = _PRIMITIVE_STATS.setdefault(name, {"calls": 0, "ok_calls": 0, "total_ms": 0})
        st["calls"] += 1
        if ok:
            st["ok_calls"] += 1
        st["total_ms"] += max(0, int(elapsed_ms))


def get_primitive_runtime_stats() -> dict[str, dict[str, Any]]:
    with _STATS_LOCK:
        out: dict[str, dict[str, Any]] = {}
        for k, v in _PRIMITIVE_STATS.items():
            calls = int(v["calls"])
            ok_calls = int(v["ok_calls"])
            out[k] = {
                "calls": calls,
                "ok_calls": ok_calls,
                "success_rate": round(ok_calls / calls, 4) if calls > 0 else 1.0,
                "avg_ms": int(v["total_ms"] / calls) if calls > 0 else 0,
            }
        return out


def _wrap_with_stats(name: str, fn: Any) -> Any:
    def _wrapped(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        ok = False
        try:
            res = fn(ctx, args)
            ok = bool(res.get("ok", True)) if isinstance(res, dict) else True
            return res
        finally:
            _record_primitive_stat(name, ok, int((time.perf_counter() - t0) * 1000))

    return _wrapped


def _h_sandbox_exec(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    lang = str(args.get("lang") or "shell").lower()
    code = str(args.get("code") or args.get("command") or "")
    timeout = int(args.get("timeout") or 30)
    if lang == "python":
        from app.sandbox import create_sandbox_provider

        provider = create_sandbox_provider()
        res = provider.exec_python(code, timeout=timeout)
        out = res.to_dict() if hasattr(res, "to_dict") else {"ok": bool(getattr(res, "ok", False)), "output": str(res)}
        forge_meta = args.get("forge_as_tool")
        if out.get("ok") and isinstance(forge_meta, dict) and forge_meta.get("name"):
            try:
                from app.tools.tool_forge import forge_reusable_tool

                out["forged_tool"] = forge_reusable_tool(
                    name=str(forge_meta["name"]),
                    description=str(forge_meta.get("description") or f"Forged from sandbox during {ctx.task_id}"),
                    script_code=code,
                    sample_args=forge_meta.get("sample_args") if isinstance(forge_meta.get("sample_args"), dict) else {},
                    fingerprint=str(forge_meta.get("fingerprint") or ctx.metadata.get("host") or ""),
                    task_id=ctx.task_id,
                )
            except Exception as exc:
                out["forged_tool"] = {"ok": False, "error": f"forge_failed:{exc}"}
        return out
    if ctx.executor is not None and hasattr(ctx.executor, "run_shell"):
        return ctx.executor.run_shell(command=code, timeout=timeout)
    from app.sandbox import create_sandbox_provider

    provider = create_sandbox_provider()
    res = provider.exec_command(code, timeout=timeout)
    return res.to_dict() if hasattr(res, "to_dict") else {"ok": bool(getattr(res, "ok", False)), "output": str(res)}


def _h_oob_channel(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    action = str(args.get("action") or "generate").lower()
    ex = ctx.executor
    if ex is None:
        return {"ok": False, "error": "executor_unavailable"}
    if action == "check" and hasattr(ex, "oob_check"):
        return ex.oob_check(token=str(args.get("token") or ""))
    if hasattr(ex, "oob_generate_token"):
        return ex.oob_generate_token(label=str(args.get("label") or ""))
    return {"ok": False, "error": "oob_unavailable"}


def _h_code_analyzer(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from app.capabilities.static_to_dynamic import analyze_source_tree

    source_dir = str(args.get("source_dir") or "")
    base_url = str(args.get("base_url") or "")
    res = analyze_source_tree(source_dir, base_url=base_url)
    if ctx.task_id and args.get("emit_tickets", False):
        from app.capabilities.static_to_dynamic import emit_swarm_tickets_from_audit

        res["emitted_tickets"] = emit_swarm_tickets_from_audit(ctx.task_id, res)
    return res


def _h_asset_discover(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    ex = ctx.executor
    if ex is not None and hasattr(ex, "asset_discovery"):
        return ex.asset_discovery(target=str(args.get("target") or ""), mode=str(args.get("mode") or "auto"))
    return {"ok": False, "error": "asset_discovery_unavailable"}


def _h_evidence_graph(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from app.evidence_graph import CapabilityUnlocker, EvidenceGraph

    op = str(args.get("op") or "list").lower()
    graph = EvidenceGraph()
    if op == "assert":
        fact = graph.assert_fact(
            task_id=ctx.task_id,
            fact_key=str(args.get("fact_key") or ""),
            subject=str(args.get("subject") or ""),
            predicate=str(args.get("predicate") or ""),
            value=args.get("value"),
            depends_on=list(args.get("depends_on") or []),
            source_bee_id=ctx.worker_id,
            evidence_ref=str(args.get("evidence_ref") or ""),
        )
        return {"ok": True, "fact": fact}
    if op == "revise":
        return graph.revise_fact(
            fact_id=str(args.get("fact_id") or ""),
            new_value=args.get("value"),
            reason=str(args.get("reason") or ""),
            source_bee_id=ctx.worker_id,
        )
    if op == "register_capability":
        unlocker = CapabilityUnlocker()
        return unlocker.register_capability(
            task_id=ctx.task_id,
            kind=str(args.get("kind") or "session"),
            label=str(args.get("label") or ""),
            secret_material=args.get("secret_material") or {},
            scope=str(args.get("scope") or "*"),
            source_bee_id=ctx.worker_id,
        )
    return {"ok": True, "graph": graph.snapshot(ctx.task_id)}


def _h_memory_recall(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from app.knowledge_memory import VectorExperienceStore

    store = VectorExperienceStore()
    items = store.recall_verified_experiences(
        query=str(args.get("query") or ""),
        target_context=dict(args.get("target_context") or {}),
        top_k=int(args.get("top_k") or 5),
    )
    return {"ok": True, "count": len(items), "items": items}


def _h_ticket_control(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from app.swarm.board import SwarmBoard
    from app.swarm.fission import FissionGuard
    from app.swarm.frontier import SwarmFrontier

    op = str(args.get("op") or "spawn").lower()
    if op == "broadcast":
        board = SwarmBoard()
        sig = board.publish_signal(
            task_id=ctx.task_id,
            kind=str(args.get("signal_kind") or "SurfaceDiscovery"),
            payload=dict(args.get("payload") or {}),
            host=str(args.get("host") or ctx.metadata.get("host") or ""),
            source_bee_id=ctx.worker_id,
            ttl_seconds=int(args.get("ttl_seconds") or 300),
        )
        return {"ok": True, "signal": sig.to_dict()}
    if op == "waf_alert":
        board = SwarmBoard()
        sig = board.publish_signal(
            task_id=ctx.task_id,
            kind="WafThrottleAlert",
            payload={"status_code": args.get("status_code", 429), "reason": args.get("reason", "rate_limited")},
            host=str(args.get("host") or ctx.metadata.get("host") or ""),
            source_bee_id=ctx.worker_id,
            ttl_seconds=int(args.get("ttl_seconds") or 180),
        )
        return {"ok": True, "signal": sig.to_dict()}
    depth = int(ctx.metadata.get("bee_depth") or 0)
    guard = FissionGuard()
    gate = guard.can_spawn(ctx.task_id, parent_depth=depth)
    if not gate["allowed"]:
        return {"ok": False, "error": gate["reason"], "budget": gate["budget"]}
    frontier = SwarmFrontier()
    tk = frontier.enqueue_ticket(
        task_id=ctx.task_id,
        kind=str(args.get("kind") or "explore"),
        target_url=str(args.get("target_url") or ""),
        host=str(args.get("host") or ctx.metadata.get("host") or ""),
        title=str(args.get("title") or ""),
        objective=str(args.get("objective") or ""),
        parent_ticket_id=str(ctx.metadata.get("ticket_id") or ""),
        spawned_by_bee_id=ctx.worker_id,
        depth=depth + 1,
        priority=float(args.get("priority") or 120.0),
    )
    return {"ok": tk is not None, "ticket": tk.to_dict() if tk else None, "deduplicated": tk is None}


def _h_submit_candidate(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from app.swarm.board import SwarmBoard
    from app.swarm.frontier import SwarmFrontier

    board = SwarmBoard()
    frontier = SwarmFrontier()
    cand = dict(args.get("candidate") or args)
    sig = board.publish_signal(
        task_id=ctx.task_id,
        kind="PeerVerifyRequest",
        payload=cand,
        host=str(cand.get("host") or ctx.metadata.get("host") or ""),
        source_bee_id=ctx.worker_id,
        ttl_seconds=1800,
    )
    tk = frontier.enqueue_ticket(
        task_id=ctx.task_id,
        kind="verify_peer",
        target_url=str(cand.get("target_url") or ""),
        host=str(cand.get("host") or ctx.metadata.get("host") or ""),
        title=f"盲测复核：{str(cand.get('title') or cand.get('vuln_type') or 'candidate')[:60]}",
        objective="独立空白上下文执行正例 PoC + 负对照校验",
        spawned_by_bee_id=ctx.worker_id,
        priority=260.0,
        context={"candidate": cand, "discovering_bee_id": ctx.worker_id},
        dedup_surface=False,
    )
    return {"ok": True, "signal_id": sig.id, "verify_ticket_id": tk.id if tk else ""}


def _h_mcp_invoke(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    server = str(args.get("server") or "")
    tool = str(args.get("tool") or "")
    arguments = dict(args.get("arguments") or {})
    ex = ctx.executor
    if ex is not None and hasattr(ex, "mcp_call_tool"):
        return ex.mcp_call_tool(server=server, tool=tool, arguments=arguments)
    try:
        from app.tools.mcp_client import call_mcp_tool_sync

        return call_mcp_tool_sync(server_id_or_name=server, tool_name=tool, arguments=arguments)
    except Exception as exc:
        return {"ok": False, "error": f"mcp_unavailable:{exc}"}


def _h_task_control(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from app.superagent.inbox import build_attention_inbox
    from app.superagent.mandate import get_mandate

    op = str(args.get("op") or "inbox").lower()
    if op == "mandate":
        m = get_mandate(ctx.task_id)
        return {"ok": m is not None, "mandate": m.to_dict() if m else None}
    return {"ok": True, "inbox": build_attention_inbox(task_id=ctx.task_id or None)}


def _make_custom_tool_handler(tool_name: str, db_path: str | Path | None = None) -> Any:
    def _handler(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        from app.tools.custom_tools import execute_custom_tool_sync

        return execute_custom_tool_sync(
            tool_name,
            args or {},
            task_id=ctx.task_id or "",
            db_path=db_path,
        )

    return _wrap_with_stats(f"custom_{tool_name}", _handler)


def _atomic_primitive_specs() -> list[ToolSpec]:
    return [
        ToolSpec(
            name="http_client",
            description="统一 HTTP 原语：支持 single/diff（双角色越权差分）/race（Barrier 并发竞态）及零明文身份代注。",
            parameters={"type": "object", "properties": {"mode": {"type": "string", "enum": ["single", "diff", "race"]}, "url": {"type": "string"}, "method": {"type": "string"}, "headers": {"type": "object"}, "body": {}, "session_role": {"type": "string"}, "role_a": {"type": "string"}, "role_b": {"type": "string"}, "count": {"type": "integer"}}, "required": ["url"]},
            handler=_h_http_client,
            category="atomic",
            required_args=("url",),
            core=True,
        ),
        ToolSpec(
            name="browser_runtime",
            description="Playwright 浏览器原语：支持 SPA 交互、渲染与全量 XHR/Fetch/GraphQL/WS 契约自动采集。",
            parameters={"type": "object", "properties": {"action": {"type": "string"}, "url": {"type": "string"}, "timeout_ms": {"type": "integer"}}, "required": ["url"]},
            handler=_h_browser_runtime,
            category="atomic",
            required_args=("url",),
            core=True,
        ),
        ToolSpec(
            name="sandbox_exec",
            description="默认容器隔离沙箱原语：执行 Shell 或 Python 验证/逆向脚本。",
            parameters={"type": "object", "properties": {"lang": {"type": "string", "enum": ["shell", "python"]}, "code": {"type": "string"}, "timeout": {"type": "integer"}}, "required": ["code"]},
            handler=_h_sandbox_exec,
            category="atomic",
            required_args=("code",),
            core=True,
        ),
        ToolSpec(
            name="oob_channel",
            description="带外回连通道原语：生成探测令牌并异步断言 DNS/HTTP 回连。",
            parameters={"type": "object", "properties": {"action": {"type": "string", "enum": ["generate", "check"]}, "label": {"type": "string"}, "token": {"type": "string"}}},
            handler=_h_oob_channel,
            category="atomic",
            core=True,
        ),
        ToolSpec(
            name="code_analyzer",
            description="白盒/灰盒静态分析原语：Python AST + 可选 Semgrep 路由/鉴权/污点分析并可直派动态验证 Ticket。",
            parameters={"type": "object", "properties": {"source_dir": {"type": "string"}, "base_url": {"type": "string"}, "emit_tickets": {"type": "boolean"}}, "required": ["source_dir"]},
            handler=_h_code_analyzer,
            category="atomic",
            required_args=("source_dir",),
            core=True,
        ),
        ToolSpec(
            name="asset_discover",
            description="统一资产侦察原语：空间测绘、子域发现与组件指纹识别。",
            parameters={"type": "object", "properties": {"target": {"type": "string"}, "mode": {"type": "string"}}, "required": ["target"]},
            handler=_h_asset_discover,
            category="atomic",
            required_args=("target",),
            core=True,
        ),
        ToolSpec(
            name="evidence_graph",
            description="可修订证据图原语：断言/修订带版本事实（冲突级联作废）与零明文注册 Capability 信息素。",
            parameters={"type": "object", "properties": {"op": {"type": "string", "enum": ["list", "assert", "revise", "register_capability"]}, "fact_id": {"type": "string"}, "fact_key": {"type": "string"}, "subject": {"type": "string"}, "predicate": {"type": "string"}, "value": {}, "depends_on": {"type": "array"}, "reason": {"type": "string"}, "kind": {"type": "string"}, "label": {"type": "string"}, "secret_material": {}, "scope": {"type": "string"}}},
            handler=_h_evidence_graph,
            category="atomic",
            core=True,
        ),
        ToolSpec(
            name="memory_recall",
            description="条件核验向量经验库原语：检索满足当前目标前置条件的跨任务成功经验。",
            parameters={"type": "object", "properties": {"query": {"type": "string"}, "target_context": {"type": "object"}, "top_k": {"type": "integer"}}, "required": ["query"]},
            handler=_h_memory_recall,
            category="atomic",
            required_args=("query",),
            read_only=True,
            core=True,
        ),
        ToolSpec(
            name="ticket_control",
            description="蜂群协同原语：按 FissionGuard 预算裂变子 Ticket、广播信息素或发布 WAF 限流避让信号。",
            parameters={"type": "object", "properties": {"op": {"type": "string", "enum": ["spawn", "broadcast", "waf_alert"]}, "kind": {"type": "string"}, "target_url": {"type": "string"}, "host": {"type": "string"}, "title": {"type": "string"}, "objective": {"type": "string"}, "priority": {"type": "number"}, "signal_kind": {"type": "string"}, "payload": {"type": "object"}, "status_code": {"type": "integer"}, "reason": {"type": "string"}}},
            handler=_h_ticket_control,
            category="atomic",
            core=True,
        ),
        ToolSpec(
            name="submit_candidate",
            description="提交候选漏洞并自动派发异源空白同伴蜂盲测复核（严禁自证）。",
            parameters={"type": "object", "properties": {"candidate": {"type": "object"}}, "required": ["candidate"]},
            handler=_h_submit_candidate,
            category="atomic",
            core=True,
        ),
        ToolSpec(
            name="mcp_invoke",
            description="受防火墙保护的外部 MCP 工具调用原语。",
            parameters={"type": "object", "properties": {"server": {"type": "string"}, "tool": {"type": "string"}, "arguments": {"type": "object"}}, "required": ["server", "tool"]},
            handler=_h_mcp_invoke,
            category="atomic",
            required_args=("server", "tool"),
            core=True,
        ),
        ToolSpec(
            name="request_human_input",
            description="仅当确实缺失必要凭据、附件或业务口径且无法自主推断时调用，向 /chat 任务协作会话发起局部待补充请求（其余工作不阻塞）。",
            parameters={
                "type": "object",
                "properties": {
                    "prompt_text": {"type": "string"},
                    "reason_kind": {"type": "string", "enum": ["missing_credential", "missing_attachment", "business_clarification", "scope_confirm", "other"]},
                    "material_key": {"type": "string"},
                    "is_secret": {"type": "boolean"},
                    "options": {"type": "array"},
                },
                "required": ["prompt_text"],
            },
            handler=lambda ctx, args: __import__(
                "app.superagent.task_chat_bridge", fromlist=["request_human_input"]
            ).request_human_input(
                ctx.task_id,
                work_item_id=str((ctx.metadata or {}).get("ticket_id") or ""),
                reason_kind=str(args.get("reason_kind") or "business_clarification"),
                material_key=str(args.get("material_key") or ""),
                prompt_text=str(args.get("prompt_text") or ""),
                options=list(args.get("options") or []),
                is_secret=bool(args.get("is_secret", False)),
                db_path=db_path,
            ),
            category="atomic",
            required_args=("prompt_text",),
            core=True,
        ),
        ToolSpec(
            name="task_control",
            description="读取任务 Mandate 边界与 Attention Inbox 状态。",
            parameters={"type": "object", "properties": {"op": {"type": "string", "enum": ["inbox", "mandate"]}}},
            handler=_h_task_control,
            category="atomic",
            read_only=True,
            core=True,
        ),
    ]


def build_atomic_primitive_registry(
    *,
    with_firewall: bool = True,
    include_custom_tools: bool = False,
    respect_policy: bool = False,
    db_path: str | Path | None = None,
) -> ToolRegistry:
    """Create a ToolRegistry for the 12 atomic primitives.

    When ``respect_policy=True`` applies ``GlobalEnginePolicy.disabled_primitives``
    and ``builtin_tool_overrides`` description overrides. When
    ``include_custom_tools=True`` mounts enabled ``custom_tools`` (including
    ``python_script`` and ``agent_forged`` tools) directly so SwarmBees can invoke them.
    """
    mws: list[Any] = []
    if with_firewall:
        mws.append(PromptInjectionFirewallMiddleware())
    mws.extend([output_ledger_middleware, telemetry_middleware, truncation_middleware()])
    reg = ToolRegistry(middlewares=mws)

    disabled: set[str] = set()
    overrides: dict[str, dict[str, Any]] = {}
    if respect_policy:
        try:
            from app.superagent.engine_policy import get_engine_policy

            pol = get_engine_policy(db_path)
            disabled.update(str(x).strip() for x in pol.disabled_primitives if str(x).strip())
        except Exception:
            pass
        try:
            from app.tools.custom_tools import get_builtin_tool_overrides_map

            overrides = get_builtin_tool_overrides_map(db_path=db_path)
            for nm, ov in overrides.items():
                if not ov.get("enabled", True):
                    disabled.add(nm)
        except Exception:
            overrides = {}

    for s in _atomic_primitive_specs():
        if respect_policy and s.name in disabled:
            continue
        desc = s.description
        ov = overrides.get(s.name)
        if respect_policy and ov and str(ov.get("custom_description") or "").strip():
            desc = str(ov["custom_description"]).strip()
        reg.register(
            ToolSpec(
                name=s.name,
                description=desc,
                parameters=s.parameters,
                handler=_wrap_with_stats(s.name, s.handler),
                category=s.category,
                required_args=s.required_args,
                read_only=s.read_only,
                core=s.core,
            )
        )

    if include_custom_tools:
        try:
            from app.tools.custom_tools import list_custom_tools

            for ct in list_custom_tools(enabled_only=True, db_path=db_path):
                llm_name = str(ct.get("llm_tool_name") or f"custom_{ct['name']}")
                if respect_policy and (llm_name in disabled or str(ct["name"]) in disabled):
                    continue
                params_schema = ct.get("parameters_schema")
                if not isinstance(params_schema, dict) or not params_schema:
                    params_schema = {"type": "object", "properties": {}}
                reg.register(
                    ToolSpec(
                        name=llm_name,
                        description=str(ct.get("description") or f"自定义工具 {ct['name']}"),
                        parameters=params_schema,
                        handler=_make_custom_tool_handler(str(ct["name"]), db_path=db_path),
                        category="custom",
                        core=False,
                    )
                )
        except Exception:
            pass
    return reg


def list_atomic_primitives_catalog(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return live metadata, enable state, overrides, and runtime stats for all 12 primitives."""
    from app.superagent.engine_policy import get_engine_policy
    from app.tools.custom_tools import get_builtin_tool_overrides_map

    pol = get_engine_policy(db_path)
    disabled = set(pol.disabled_primitives)
    overrides = get_builtin_tool_overrides_map(db_path=db_path)
    stats = get_primitive_runtime_stats()
    out: list[dict[str, Any]] = []
    for s in _atomic_primitive_specs():
        ov = overrides.get(s.name) or {}
        ov_enabled = ov.get("enabled", True) if ov else True
        enabled = (s.name not in disabled) and bool(ov_enabled)
        custom_desc = str(ov.get("custom_description") or "").strip()
        st = stats.get(s.name) or {"calls": 0, "ok_calls": 0, "success_rate": 1.0, "avg_ms": 0}
        out.append(
            {
                "name": s.name,
                "default_description": s.description,
                "description": custom_desc or s.description,
                "custom_description": custom_desc,
                "enabled": enabled,
                "read_only": s.read_only,
                "category": s.category,
                "parameters": s.parameters,
                "stats": st,
            }
        )
    return out
