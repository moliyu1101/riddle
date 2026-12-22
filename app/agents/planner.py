"""纵深轨事件驱动规划智能体（Planner）与探索意图前沿（ExplorationIntent Frontier）。

核心职责：
1. 维护 9 大安全评估覆盖维度矩阵（Coverage Matrix），量化每个目标的盲区与进展；
2. 采用「轻量索引 + 事实摘要 + 踩坑反思（Index + Facts + Reflection）」快照驱动规划，防止上下文膨胀；
3. 终态意图确定性提炼已证实事实（facts）与避坑反思（reflection），反哺后续意图不走回头路；
4. 高危/严重发现落库后确定性触发关联边界核验意图（chain_escalate），以及混合模式（hybrid）高价值目标自动升轨。
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent_runtime import AGENT_EXECUTOR
from app.db.models import (
    ExplorationIntent,
    Finding,
    FusionGraphNode,
    GlobalAsset,
    Target,
    Task,
    TaskCredential,
    to_cst_iso,
)
from app.fusion.scope_guard import normalize_host
from app.llm.client import LLMClient
from app.telemetry import traced
from app.tools.program_profile import render_program_profile_block
from app.vault import render_credentials_prompt_block

logger = logging.getLogger(__name__)

ASSESSMENT_DIMENSIONS: tuple[tuple[str, str], ...] = (
    ("recon", "资产与入口侦察"),
    ("js_contract", "前端路由与接口契约"),
    ("unauth_exposure", "未授权访问与配置暴露"),
    ("auth_idor", "多角色鉴权与越权隔离"),
    ("injection_rce", "服务端输入与参数边界"),
    ("file_transfer", "文件传输与路径边界"),
    ("business_logic", "业务状态机与流程一致性"),
    ("chain_escalate", "高危发现关联边界深挖"),
    ("audit_verify", "存量线索复核与证据闭环"),
)
VALID_DIMENSIONS = frozenset(d[0] for d in ASSESSMENT_DIMENSIONS)
DIMENSION_LABELS = dict(ASSESSMENT_DIMENSIONS)

_VULN_TYPE_TO_DIM: tuple[tuple[tuple[str, ...], str], ...] = (
    (("越权", "idor", "鉴权", "权限", "broken access"), "auth_idor"),
    (("未授权", "敏感信息", "actuator", "swagger", "配置", "泄露"), "unauth_exposure"),
    (("js", "源码", "前端", "接口暴露", "ak", "sk"), "js_contract"),
    (("注入", "sql", "命令", "模板", "反序列化", "ssrf", "xxe", "rce"), "injection_rce"),
    (("上传", "下载", "任意文件", "目录遍历", "path"), "file_transfer"),
    (("逻辑", "状态机", "金额", "并发", "越步", "重放"), "business_logic"),
)


def normalize_dimension(value: str | None) -> str:
    v = str(value or "recon").strip().lower()
    return v if v in VALID_DIMENSIONS else "audit_verify"


def infer_dimension_from_vuln_type(vuln_type: str) -> str:
    low = (vuln_type or "").strip().lower()
    for keywords, dim in _VULN_TYPE_TO_DIM:
        if any(k in low for k in keywords):
            return dim
    return "audit_verify"


def compute_coverage_matrix(
    intents: list[ExplorationIntent],
    findings: list[Finding],
    *,
    hosts: list[str] | None = None,
) -> dict[str, Any]:
    """统计 9 大评估维度汇总状态，并计算 Asset × Dimension 二维覆盖率矩阵与缺口清单。"""
    by_dim: dict[str, dict[str, Any]] = {
        dim: {
            "dimension": dim,
            "label": label,
            "state": "untested",
            "total_intents": 0,
            "open_count": 0,
            "running_count": 0,
            "done_count": 0,
            "findings_count": 0,
        }
        for dim, label in ASSESSMENT_DIMENSIONS
    }

    host_set: list[str] = []
    seen_hosts: set[str] = set()
    for h in hosts or []:
        nh = normalize_host(h)
        if nh and nh not in seen_hosts:
            seen_hosts.add(nh)
            host_set.append(nh)
    for it in intents:
        nh = normalize_host(it.host or it.target_url)
        if nh and nh not in seen_hosts:
            seen_hosts.add(nh)
            host_set.append(nh)
    for f in findings:
        if (f.status or "") == "superseded":
            continue
        nh = normalize_host(f.target_url)
        if nh and nh not in seen_hosts:
            seen_hosts.add(nh)
            host_set.append(nh)
    host_set = host_set[:30]

    # 二维状态表：(host, dim) -> rank/state
    state_rank = {"untested": 0, "open": 1, "done": 2, "running": 3, "finding": 4}
    cell_map: dict[tuple[str, str], str] = {
        (h, d): "untested" for h in host_set for d, _ in ASSESSMENT_DIMENSIONS
    }

    def _bump_cell(h: str, d: str, new_st: str) -> None:
        if (h, d) not in cell_map:
            return
        cur = cell_map[(h, d)]
        if state_rank.get(new_st, 0) > state_rank.get(cur, 0):
            cell_map[(h, d)] = new_st

    for it in intents:
        dim = normalize_dimension(it.dimension)
        slot = by_dim[dim]
        slot["total_intents"] += 1
        st = (it.state or "open").lower()
        nh = normalize_host(it.host or it.target_url)
        if st == "running":
            slot["running_count"] += 1
            if nh:
                _bump_cell(nh, dim, "running")
        elif st in ("open", "paused"):
            slot["open_count"] += 1
            if nh:
                _bump_cell(nh, dim, "open")
        elif st in ("done", "exhausted", "blocked"):
            slot["done_count"] += 1
            if nh:
                _bump_cell(nh, dim, "done")

    for f in findings:
        if (f.status or "") == "superseded":
            continue
        dim = infer_dimension_from_vuln_type(f.vuln_type or "")
        by_dim[dim]["findings_count"] += 1
        nh = normalize_host(f.target_url)
        if nh:
            _bump_cell(nh, dim, "finding")

    covered = 0
    dimensions_out: list[dict[str, Any]] = []
    for dim, _ in ASSESSMENT_DIMENSIONS:
        slot = by_dim[dim]
        if slot["findings_count"] > 0:
            slot["state"] = "finding"
            covered += 1
        elif slot["running_count"] > 0:
            slot["state"] = "running"
            covered += 1
        elif slot["done_count"] > 0:
            slot["state"] = "done"
            covered += 1
        elif slot["open_count"] > 0:
            slot["state"] = "open"
        else:
            slot["state"] = "untested"
        dimensions_out.append(slot)

    asset_rows: list[dict[str, Any]] = []
    uncovered_cells: list[dict[str, str]] = []
    covered_cells = 0
    core_dims = ("recon", "js_contract", "unauth_exposure", "auth_idor", "injection_rce", "file_transfer", "business_logic")
    for h in host_set:
        cells: dict[str, str] = {}
        host_cov = 0
        for dim, label in ASSESSMENT_DIMENSIONS:
            cst = cell_map.get((h, dim), "untested")
            cells[dim] = cst
            if cst in ("done", "running", "finding"):
                covered_cells += 1
                host_cov += 1
            elif cst == "untested" and dim in core_dims:
                uncovered_cells.append({"host": h, "dimension": dim, "label": label})
        asset_rows.append({
            "host": h,
            "cells": cells,
            "covered_count": host_cov,
            "coverage_ratio": round(host_cov / max(1, len(ASSESSMENT_DIMENSIONS)), 4),
        })

    total = len(ASSESSMENT_DIMENSIONS)
    total_cells = len(host_set) * total
    return {
        "dimensions": dimensions_out,
        "covered_count": covered,
        "total_dimensions": total,
        "coverage_ratio": round(covered / max(1, total), 4),
        "asset_matrix": {
            "hosts": host_set,
            "rows": asset_rows,
            "covered_cells": covered_cells,
            "total_cells": total_cells,
            "cell_coverage_ratio": round(covered_cells / max(1, total_cells), 4) if total_cells else 0.0,
            "uncovered_cells": uncovered_cells[:36],
        },
    }


def intent_to_dto(it: ExplorationIntent) -> dict[str, Any]:
    dim = normalize_dimension(it.dimension)
    return {
        "id": it.id,
        "task_id": it.task_id,
        "parent_intent_id": it.parent_intent_id or "",
        "anchor_finding_id": it.anchor_finding_id or "",
        "target_url": it.target_url or "",
        "host": it.host or "",
        "dimension": dim,
        "dimension_label": DIMENSION_LABELS.get(dim, dim),
        "title": it.title or "",
        "hypothesis": it.hypothesis or "",
        "directive": it.directive or "",
        "priority": float(it.priority or 0.0),
        "state": it.state or "open",
        "assigned_worker": it.assigned_worker or "",
        "attempt_count": int(it.attempt_count or 0),
        "result_summary": it.result_summary or "",
        "facts": list(it.facts or []),
        "reflection": it.reflection or "",
        "created_at": to_cst_iso(it.created_at),
        "updated_at": to_cst_iso(it.updated_at),
    }


def build_deterministic_reflection(
    intent: ExplorationIntent,
    worker_result: dict[str, Any],
    cognition: dict[str, Any] | None = None,
) -> tuple[list[str], str, str]:
    """意图终态确定性提炼：(facts, reflection, terminal_state)。"""
    findings = worker_result.get("findings") or []
    verdict = str(worker_result.get("verdict") or "no_vuln")
    rounds = int(worker_result.get("rounds") or 0)
    summary = str(worker_result.get("summary") or "").strip()
    lead = str(worker_result.get("deepen_lead") or "").strip()
    error = str(worker_result.get("error") or "").strip()

    facts: list[str] = []
    cog = cognition or {}
    for item in (cog.get("confirmed") or []):
        s = str(item or "").strip()
        if s and s not in facts:
            facts.append(s[:240])
    for intel in (worker_result.get("reported_intel") or []):
        if isinstance(intel, dict) and intel.get("summary"):
            s = str(intel["summary"]).strip()
            if s and s not in facts:
                facts.append(s[:240])
    for f in findings:
        if isinstance(f, dict) and f.get("title"):
            is_verified = str(f.get("review_verdict") or "") == "accepted" and bool(f.get("reproduced"))
            label = "已证实漏洞" if is_verified else "待复核候选问题"
            s = f"{label}：{f.get('title')} ({f.get('severity_claimed', '')}) @ {f.get('target_url', '')}"
            if s not in facts:
                facts.append(s[:240])
    facts = facts[:12]

    excluded = [str(x).strip()[:160] for x in (cog.get("excluded") or []) if str(x).strip()]
    verdict_low = verdict.lower()
    err_low = error.lower()
    if findings:
        titles = "、".join(str(f.get("title") or "")[:40] for f in findings[:3] if isinstance(f, dict))
        verified_cnt = sum(1 for f in findings if isinstance(f, dict) and str(f.get("review_verdict") or "") == "accepted" and bool(f.get("reproduced")))
        if verified_cnt:
            reflection = f"实证产出 {verified_cnt} 项已复核漏洞（共 {len(findings)} 项候选：{titles}）；可基于已暴露接口或会话状态继续评估关联边界。"
        else:
            reflection = f"产出 {len(findings)} 项待复核候选问题（{titles}）；尚未经独立复核确认，暂不视为已证实结论。"
        terminal_state = "done"
    elif any(tok in verdict_low or tok in err_low for tok in ("waiting_input", "awaiting_input")):
        reflection = f"等待用户补充必要信息：{summary or error or '缺少输入'}；不计为耗尽或失败。"
        terminal_state = "waiting_input"
    elif any(tok in verdict_low or tok in err_low for tok in ("parse_error", "protocol_error", "timeout", "incomplete")):
        reflection = f"执行未完整收敛（{verdict or 'incomplete'}）：{error or summary or '输出解析或超时'}；保留待重试，勿误判为已穷尽。"
        terminal_state = "incomplete"
    elif "program profile" in err_low or "范围守卫" in error or "blocked" in verdict_low:
        reflection = f"受合规策略或访问边界限制提前收敛：{error or summary or '目标阻断'}；后续避免对该受限端点重复发包。"
        terminal_state = "blocked"
    elif lead or excluded:
        parts = []
        if excluded:
            parts.append("已排除路线：" + "；".join(excluded[:3]))
        if lead:
            parts.append("遗留待深挖线索：" + lead[:180])
        reflection = "｜".join(parts)
        terminal_state = "done" if lead else "exhausted"
    else:
        base_msg = summary[:160] or error[:160] or "常规验证未发现可证实风险"
        reflection = f"执行 {rounds} 轮后收敛（{verdict}）：{base_msg}；同维度无需重复探测，建议转向其它未覆盖维度。"
        terminal_state = "exhausted" if rounds > 0 else "done"

    return facts, reflection[:600], terminal_state


async def spawn_chain_followup_intent(
    session: AsyncSession,
    task: Task,
    finding_dict: dict[str, Any],
    *,
    anchor_finding_id: str = "",
    host_hint: str = "",
) -> ExplorationIntent | None:
    """高危/严重发现落库后，确定性派生下一跳关联边界验证意图（chain_escalate）。"""
    sev = str(finding_dict.get("severity_claimed") or "").strip().lower()
    if sev not in {"严重", "高危", "critical", "high"}:
        return None

    t_url = str(finding_dict.get("target_url") or "").strip()
    host = normalize_host(t_url) or normalize_host(host_hint) or ""
    if not host:
        return None
    if not t_url:
        t_url = f"https://{host}"

    f_title = str(finding_dict.get("title") or "高危问题").strip()
    v_type = str(finding_dict.get("vuln_type") or "安全缺陷").strip()

    existing = (
        await session.execute(
            select(ExplorationIntent).where(
                ExplorationIntent.task_id == task.id,
                ExplorationIntent.host == host,
                ExplorationIntent.dimension == "chain_escalate",
            )
        )
    ).scalars().all()
    if anchor_finding_id and any(it.anchor_finding_id == anchor_finding_id for it in existing):
        return None
    if any(f_title[:24] and f_title[:24] in (it.title or "") for it in existing):
        return None
    if len(existing) >= 4:
        return None

    intent = ExplorationIntent(
        task_id=task.id,
        anchor_finding_id=anchor_finding_id or "",
        target_url=t_url[:500],
        host=host[:255],
        dimension="chain_escalate",
        title=f"围绕「{f_title[:42]}」开展关联业务边界与影响范围核验"[:300],
        hypothesis=(
            f"目标已在 `{t_url[:180]}` 实证存在 {v_type}（{f_title[:60]}）。"
            "需核验同一鉴权域或相邻接口是否存在跨租户数据暴露或更深层管理权限边界失守。"
        ),
        directive=(
            f"基于已确认发现「{f_title[:80]}」提取关键会话标识、对象 ID 或配置线索，"
            "严格在任务授权范围与只读无害准则下验证相邻管理接口与跨角色访问边界；禁止重复提交原同一端点同一缺陷。"
        ),
        priority=195.0,
        state="open",
    )
    session.add(intent)
    return intent


def should_upgrade_target_to_deep(tgt: Target, worker_result: dict[str, Any]) -> bool:
    """判定混合模式（hybrid）下的广度扫描目标是否值得自动升入纵深意图队列。"""
    if (tgt.source or "") == "deep_intent":
        return False
    if float(tgt.priority_score or 0.0) >= 85.0:
        return True
    if str(worker_result.get("deepen_lead") or "").strip():
        return True
    if bool(worker_result.get("findings")):
        return True
    return False


async def seed_deep_intents_for_target(
    session: AsyncSession,
    task: Task,
    tgt: Target,
    worker_result: dict[str, Any] | None = None,
    *,
    has_credentials: bool = False,
) -> list[ExplorationIntent]:
    """为高价值目标构建初始纵深探索意图（去重写入 ExplorationIntent 前沿队列）。"""
    host = normalize_host(tgt.host or tgt.url) or (tgt.host or "")
    url = (tgt.url or f"https://{host}").strip()
    if not host or not url:
        return []

    existing = (
        await session.execute(
            select(ExplorationIntent).where(
                ExplorationIntent.task_id == task.id,
                ExplorationIntent.host == host,
            )
        )
    ).scalars().all()
    if len(existing) >= 6:
        return []
    existing_dims = {normalize_dimension(x.dimension) for x in existing}

    created: list[ExplorationIntent] = []
    wr = worker_result or {}
    lead = str(wr.get("deepen_lead") or "").strip()

    if lead and "audit_verify" not in existing_dims:
        it = ExplorationIntent(
            task_id=task.id,
            target_url=url[:500],
            host=host[:255],
            dimension="audit_verify",
            title=f"[{host}] 广度阶段高价值线索纵深闭环验证"[:300],
            hypothesis=f"广度探测识别出未打穿线索：{lead[:240]}",
            directive=f"聚焦核实并闭环以下线索：{lead[:400]}；用最小无害请求取得真实响应实证。",
            priority=175.0,
            state="open",
        )
        session.add(it)
        created.append(it)
        existing_dims.add("audit_verify")

    if "js_contract" not in existing_dims:
        it = ExplorationIntent(
            task_id=task.id,
            target_url=url[:500],
            host=host[:255],
            dimension="js_contract",
            title=f"[{host}] 前端路由、隐藏 API 契约与未授权接口盘点"[:300],
            hypothesis="现代 Web/SPA 常在前端 bundle 或接口文档中暴露未鉴权后台路由与管理端点。",
            directive=(
                f"对 `{url}` 开展前端静态脚本与 API 路由契约提取，梳理管理端接口与参数结构，"
                "将发现的高价值端点写入认知卡 confirmed/leads 供后续意图复用。"
            ),
            priority=150.0,
            state="open",
        )
        session.add(it)
        created.append(it)
        existing_dims.add("js_contract")

    if has_credentials and "auth_idor" not in existing_dims:
        it = ExplorationIntent(
            task_id=task.id,
            target_url=url[:500],
            host=host[:255],
            dimension="auth_idor",
            title=f"[{host}] 多角色会话登录与水平/垂直越权差分验证"[:300],
            hypothesis="业务查询与对象操作接口可能仅校验登录态而缺失资源归属或角色级别校验。",
            directive=(
                "优先使用 `session_login` 建立凭据保险库中的预置角色会话，"
                "针对核心用户资料、订单/单据或管理接口调用 `diff_http_responses` 开展多角色响应差分对比。"
            ),
            priority=168.0,
            state="open",
        )
        session.add(it)
        created.append(it)
        existing_dims.add("auth_idor")

    if "business_logic" not in existing_dims and len(created) < 3:
        it = ExplorationIntent(
            task_id=task.id,
            target_url=url[:500],
            host=host[:255],
            dimension="business_logic",
            title=f"[{host}] 核心业务流程状态机与参数一致性审计"[:300],
            hypothesis="多步业务流程、审批/导出或身份绑定环节可能存在状态跳变或服务端重算缺失。",
            directive=f"识别 `{url}` 的核心业务模块，在只读或无害可回滚前提下验证多步状态校验与关键业务参数边界。",
            priority=135.0,
            state="open",
        )
        session.add(it)
        created.append(it)

    return created


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if not text:
        return None
    fenced = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", text, re.I)
    if fenced:
        text = fenced.group(1)
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _extract_candidate_urls_from_task(task: Task, root_targets: list[Target]) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for t in root_targets:
        u = (t.url or "").strip()
        if not u and t.host:
            u = f"https://{t.host}"
        if u and u not in seen:
            seen.add(u)
            urls.append(u)

    for raw_line in (task.manual_targets or []):
        line = str(raw_line or "").split("#", 1)[0].strip()
        if not line:
            continue
        first_tok = line.split()[0].strip()
        if not first_tok:
            continue
        if not first_tok.startswith(("http://", "https://")):
            first_tok = f"https://{first_tok}"
        if first_tok not in seen:
            seen.add(first_tok)
            urls.append(first_tok)

    raw_q = str(task.fofa_query or "").strip()
    for token in re.findall(r"https?://[^\s\"',;]+", raw_q):
        if token not in seen:
            seen.add(token)
            urls.append(token)
    if not urls and raw_q:
        # 兼容直接填裸域名如 example.com
        for m in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", raw_q):
            cand = f"https://{m}"
            if cand not in seen:
                seen.add(cand)
                urls.append(cand)
    return urls[:15]


@traced("riddle.plan")
async def plan_next_intents(
    session: AsyncSession,
    task: Task,
    *,
    llm: LLMClient | None = None,
) -> dict[str, Any]:
    """事件驱动运行一轮 Planner：汇总轻量全局态势，更新 planner_todo 并生成下一批 ExplorationIntent。"""
    root_targets = (
        await session.execute(
            select(Target).where(Target.task_id == task.id).order_by(Target.priority_score.desc(), Target.created_at).limit(30)
        )
    ).scalars().all()
    all_intents = (
        await session.execute(
            select(ExplorationIntent)
            .where(ExplorationIntent.task_id == task.id)
            .order_by(ExplorationIntent.priority.desc(), ExplorationIntent.created_at)
        )
    ).scalars().all()
    all_findings = (
        await session.execute(
            select(Finding).where(Finding.task_id == task.id, Finding.status != "superseded").limit(50)
        )
    ).scalars().all()
    creds = (
        await session.execute(
            select(TaskCredential).where(TaskCredential.task_id == task.id)
        )
    ).scalars().all()
    graph_fact_nodes = (
        await session.execute(
            select(FusionGraphNode)
            .where(FusionGraphNode.task_id == task.id, FusionGraphNode.kind == "fact")
            .order_by(FusionGraphNode.created_at.desc())
            .limit(20)
        )
    ).scalars().all()
    task_global_assets = (
        await session.execute(
            select(GlobalAsset)
            .where(GlobalAsset.asset_type.in_(("subdomain", "service")))
            .order_by(GlobalAsset.last_seen.desc())
            .limit(200)
        )
    ).scalars().all()

    candidate_urls = _extract_candidate_urls_from_task(task, list(root_targets))
    seen_cand = set(candidate_urls)
    for ga in task_global_assets:
        tids = ga.task_ids or []
        if task.id in tids:
            u_cand = ga.value if str(ga.value or "").startswith(("http://", "https://")) else (f"https://{ga.host}" if ga.host else "")
            if u_cand and u_cand not in seen_cand and len(candidate_urls) < 25:
                seen_cand.add(u_cand)
                candidate_urls.append(u_cand)

    host_candidates = [normalize_host(u) for u in candidate_urls if normalize_host(u)]
    matrix = compute_coverage_matrix(list(all_intents), list(all_findings), hosts=host_candidates)
    if not candidate_urls:
        return {"added": 0, "todos": list(task.planner_todo or []), "coverage_matrix": matrix, "used_fallback": True}

    untested_dims = [d["dimension"] for d in matrix["dimensions"] if d["state"] == "untested"]
    uncovered_cells = (matrix.get("asset_matrix") or {}).get("uncovered_cells") or []

    # P3：超长任务自动触发探索图冷热节点 Digest 压缩（保留最近 6 条热区终态意图）
    from app.agents.context_budget import (
        build_tiered_context_bundle,
        compact_exploration_graph,
        get_archived_intent_ids,
        list_task_digests,
    )
    from app.llm.budget_gateway import query_reflection_entries

    completed_total = sum(1 for x in all_intents if x.state in ("done", "exhausted", "blocked", "stopped"))
    if completed_total >= 10:
        try:
            compact_exploration_graph(task.id, hot_keep=6, min_batch=2)
        except Exception:
            logger.debug("auto compact_exploration_graph skipped for task=%s", task.id[:8], exc_info=True)

    digests = list_task_digests(task.id, limit=12)
    archived_iids = get_archived_intent_ids(task.id)

    recent_facts: list[str] = []
    recent_reflections: list[str] = []
    for fn in graph_fact_nodes:
        lbl = str(fn.label or "").strip()
        if lbl and lbl not in recent_facts:
            recent_facts.append(lbl[:200])
    for it in all_intents:
        if str(it.id) in archived_iids:
            continue
        for fc in (it.facts or []):
            if fc and fc not in recent_facts:
                recent_facts.append(str(fc)[:200])
        if it.reflection:
            ref_str = it.reflection.get("summary", "") if isinstance(it.reflection, dict) else str(it.reflection)
            if ref_str:
                recent_reflections.append(f"[{it.host or it.target_url} / {it.dimension}] {ref_str[:200]}")

    cross_reflections: list[str] = []
    for h_cand in host_candidates[:3]:
        for cr in query_reflection_entries(exclude_task_id=task.id, host=h_cand, limit=4):
            line = f"[{cr['host']} / {cr['dimension']} · {cr['terminal_state']}] {cr['summary']}"
            if line not in cross_reflections:
                cross_reflections.append(line[:240])

    planner_system = (
        "你是知蠹（Riddle）纵深安全评估编排规划器（Planner）。\n"
        "你的职责不是亲自发包，而是阅读三层结构化态势快照（Index 索引层 / Summary 事实与冷图摘要层 / Discipline 合规硬约束层），"
        "维护跨轮待办（planner_todo）并派发最多 3 条高价值、互不重叠的下一阶段探索意图（new_intents）。\n"
        "严格输出单个 JSON 对象，格式如下（不要包含任何额外解释）：\n"
        "{\n"
        '  "planner_todo": [{"id": "t1", "title": "待办事项", "status": "in_progress|pending|done"}],\n'
        '  "new_intents": [\n'
        "    {\n"
        '      "target_url": "完整目标 URL",\n'
        '      "dimension": "recon|js_contract|unauth_exposure|auth_idor|injection_rce|file_transfer|business_logic|chain_escalate|audit_verify",\n'
        '      "title": "简明专攻标题",\n'
        '      "hypothesis": "可证伪的安全假设",\n'
        '      "directive": "给执行 Worker 的清晰核查指令（严守只读/无害与任务合规边界）",\n'
        '      "priority": 160,\n'
        '      "depends_on": ["前置意图 id（可选；仅在依赖意图终态后才可派发）"]\n'
        "    }\n"
        "  ]\n"
        "}"
    )

    discipline_blocks: list[str] = []
    prof_blk = render_program_profile_block(task.program_profile)
    if prof_blk:
        discipline_blocks.append(prof_blk)
    cred_blk = render_credentials_prompt_block(list(creds))
    if cred_blk:
        discipline_blocks.append(cred_blk)

    ctx_bundle = build_tiered_context_bundle(
        task_name=task.name,
        candidate_urls=candidate_urls,
        coverage_matrix=matrix,
        active_intent_count=sum(1 for x in all_intents if x.state in ("open", "running")),
        completed_intent_count=completed_total,
        findings_count=len(all_findings),
        planner_todos=list(task.planner_todo or []),
        hot_facts=recent_facts,
        hot_reflections=recent_reflections,
        cross_task_reflections=cross_reflections,
        digests=digests,
        discipline_blocks=discipline_blocks,
    )

    parsed_plan: dict[str, Any] | None = None
    if llm is not None:
        def _call_planner_llm() -> dict[str, Any] | None:
            try:
                msg = llm.chat(
                    [
                        {"role": "system", "content": planner_system},
                        {"role": "user", "content": ctx_bundle["prompt"]},
                    ],
                    tools=None,
                )
                return _extract_json_object(getattr(msg, "content", "") or "")
            except Exception as exc:
                logger.warning("Planner LLM call failed for task=%s: %s", task.id[:8], exc)
                return None

        loop = asyncio.get_running_loop()
        parsed_plan = await loop.run_in_executor(AGENT_EXECUTOR, _call_planner_llm)

    open_or_running_sigs = {
        (it.host, normalize_dimension(it.dimension), (it.title or "")[:36])
        for it in all_intents
        if it.state in ("open", "running")
    }
    added_intents: list[ExplorationIntent] = []
    used_fallback = False

    if isinstance(parsed_plan, dict):
        raw_todos = parsed_plan.get("planner_todo")
        if isinstance(raw_todos, list):
            clean_todos = []
            for idx, td in enumerate(raw_todos[:15]):
                if isinstance(td, dict) and str(td.get("title") or "").strip():
                    st = str(td.get("status") or "pending").lower()
                    if st not in ("pending", "in_progress", "done"):
                        st = "pending"
                    clean_todos.append({
                        "id": str(td.get("id") or f"todo-{idx + 1}")[:32],
                        "title": str(td.get("title")).strip()[:200],
                        "status": st,
                    })
            task.planner_todo = clean_todos

        for item in (parsed_plan.get("new_intents") or [])[:4]:
            if not isinstance(item, dict):
                continue
            t_url = str(item.get("target_url") or candidate_urls[0]).strip()
            host = normalize_host(t_url) or normalize_host(candidate_urls[0])
            dim = normalize_dimension(item.get("dimension"))
            title = str(item.get("title") or "").strip()
            if not host or not title:
                continue
            sig = (host, dim, title[:36])
            if sig in open_or_running_sigs:
                continue
            open_or_running_sigs.add(sig)
            try:
                prio = max(10.0, min(float(item.get("priority") or 140.0), 200.0))
            except (TypeError, ValueError):
                prio = 140.0
            raw_deps = item.get("depends_on")
            deps = [str(d).strip()[:32] for d in (raw_deps if isinstance(raw_deps, list) else []) if str(d).strip()]
            it = ExplorationIntent(
                task_id=task.id,
                target_url=t_url[:500],
                host=host[:255],
                dimension=dim,
                title=title[:300],
                hypothesis=str(item.get("hypothesis") or "").strip()[:1000],
                directive=str(item.get("directive") or title).strip()[:1500],
                priority=prio,
                depends_on=deps[:8],
                state="open",
            )
            session.add(it)
            added_intents.append(it)

    # 确定性种子/补盲保底：当首次启动，或新子域写入双图产生未覆盖单元格且 LLM 未返回新意图时，按缺口自动派单
    if not added_intents:
        if not all_intents:
            used_fallback = True
            for u in candidate_urls[:3]:
                h = normalize_host(u)
                if not h:
                    continue
                dummy_tgt = Target(task_id=task.id, url=u, host=h, priority_score=100.0)
                seeded = await seed_deep_intents_for_target(
                    session,
                    task,
                    dummy_tgt,
                    has_credentials=bool(creds),
                )
                added_intents.extend(seeded)
            if not task.planner_todo:
                task.planner_todo = [
                    {"id": "t1", "title": "完成入口资产与前端 API 契约盘点", "status": "in_progress"},
                    {"id": "t2", "title": "执行多角色鉴权边界与水平/垂直越权差分核验", "status": "pending"},
                    {"id": "t3", "title": "开展核心业务流程状态机一致性验证", "status": "pending"},
                ]
        elif uncovered_cells and not any(it.state in ("open", "running") for it in all_intents):
            used_fallback = True
            for cell in uncovered_cells[:2]:
                chost = cell["host"]
                cdim = cell["dimension"]
                clabel = cell["label"]
                sig = (chost, cdim, f"[{chost}] {clabel}"[:36])
                if sig in open_or_running_sigs:
                    continue
                open_or_running_sigs.add(sig)
                curl = next((u for u in candidate_urls if normalize_host(u) == chost), f"https://{chost}")
                it = ExplorationIntent(
                    task_id=task.id,
                    target_url=curl[:500],
                    host=chost[:255],
                    dimension=cdim,
                    title=f"[{chost}] {clabel}覆盖补盲核查"[:300],
                    hypothesis=f"资产 `{chost}` 在维度 `{clabel}` 尚未开展结构化安全核查。",
                    directive=f"围绕 `{curl}` 的 `{clabel}` 维度开展只读/无害边界取证，并将发现的新端点与已证实事实通过 upsert_assets / record_fact 实时写回双图。",
                    priority=145.0,
                    state="open",
                )
                session.add(it)
                added_intents.append(it)

    await session.flush()
    refreshed_matrix = compute_coverage_matrix([*all_intents, *added_intents], list(all_findings), hosts=host_candidates)
    return {
        "added": len(added_intents),
        "intents": [intent_to_dto(x) for x in added_intents],
        "todos": list(task.planner_todo or []),
        "coverage_matrix": refreshed_matrix,
        "used_fallback": used_fallback,
        "context_budget": {
            "total_bytes": ctx_bundle["total_bytes"],
            "index": {k: v for k, v in ctx_bundle["layers"]["index"].items() if k != "text"},
            "summary": {k: v for k, v in ctx_bundle["layers"]["summary"].items() if k != "text"},
            "discipline": {k: v for k, v in ctx_bundle["layers"]["discipline"].items() if k != "text"},
            "raw": ctx_bundle["layers"]["raw"],
        },
    }
