"""Phase P3 长程记忆压缩、成本预算网关与质量评测接口（/api/p3）：
1. 三层上下文预算实时预览（Index <= 3KB / Summary <= 12KB / Discipline / Raw）与探索图冷热 Digest 归档/展开；
2. 任务级与意图级双层 Token & USD 成本预算网关查询与策略更新；
3. 跨任务持久化双向 Reflection 经验库检索；
4. 确定性漏洞回归重放库（`baseline + proof` 提取同步、单条重放、批量重放）；
5. 内置本地真实靶场评测基准（Benchmark Harness 场景列表、启动评测、历史报告与 A/B 对比）。
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.agents.context_budget import (
    build_tiered_context_bundle,
    compact_exploration_graph,
    expand_graph_digest_sync,
    get_archived_intent_ids,
    list_task_digests,
    query_sibling_traces_sync,
)
from app.agents.planner import _extract_candidate_urls_from_task, compute_coverage_matrix
from app.db.models import ExplorationIntent, Finding, FusionGraphNode, Target, Task, TaskCredential
from app.db.session import SessionLocal
from app.eval.benchmark_harness import (
    compare_benchmark_runs,
    list_benchmark_runs,
    list_benchmark_scenarios,
    run_benchmark_suite,
)
from app.fusion.regression_suite import (
    list_finding_regressions,
    replay_batch_regressions,
    replay_finding_regression,
    sync_regressions_from_findings,
)
from app.fusion.scope_guard import normalize_host
from app.llm.budget_gateway import (
    evaluate_budget_gate,
    query_reflection_entries,
    upsert_task_budget_policy,
)
from app.security import resolve_role, token_from_headers
from app.tools.program_profile import render_program_profile_block
from app.vault import render_credentials_prompt_block

router = APIRouter(prefix="/api/p3", tags=["p3-governance"])


def _require_non_observer(request: Request) -> None:
    if resolve_role(token_from_headers(request.headers)) == "observer":
        raise HTTPException(status_code=403, detail="观察者只读令牌无权执行此操作")


class CompactGraphBody(BaseModel):
    hot_keep: int = Field(default=6, ge=0, le=50)
    min_batch: int = Field(default=2, ge=1, le=20)
    force: bool = True


class BudgetPolicyBody(BaseModel):
    max_task_tokens: int = Field(default=0, ge=0)
    max_task_usd: float = Field(default=0.0, ge=0.0)
    max_intent_tokens: int = Field(default=0, ge=0)
    max_intent_usd: float = Field(default=0.0, ge=0.0)
    warn_ratio: float = Field(default=0.80, ge=0.50, le=0.98)
    economy_model: str = Field(default="", max_length=120)
    input_usd_per_1m: float = Field(default=0.0, ge=0.0)
    output_usd_per_1m: float = Field(default=0.0, ge=0.0)


class SyncRegressionsBody(BaseModel):
    task_id: str = ""
    finding_id: str = ""
    limit: int = Field(default=100, ge=1, le=500)


class ReplayBatchBody(BaseModel):
    task_id: str = ""
    status_filter: str = ""
    limit: int = Field(default=25, ge=1, le=100)
    allow_write: bool = False


class RunBenchmarkBody(BaseModel):
    name: str = ""
    mode: str = Field(default="deterministic_pipeline")
    scenario_ids: list[str] = Field(default_factory=list)
    max_tokens_budget: int = Field(default=80000, ge=4000, le=1000000)


# ---------- 1. 三层上下文预算与冷图 Digest ----------

@router.get("/tasks/{task_id}/context-preview")
async def get_task_context_preview(task_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    async with SessionLocal() as session:
        task = await session.get(Task, task_id)
        if not task:
            raise HTTPException(status_code=404, detail="任务不存在")
        targets = (
            await session.execute(select(Target).where(Target.task_id == task_id).limit(30))
        ).scalars().all()
        intents = (
            await session.execute(select(ExplorationIntent).where(ExplorationIntent.task_id == task_id))
        ).scalars().all()
        findings = (
            await session.execute(
                select(Finding).where(Finding.task_id == task_id, Finding.status != "superseded").limit(50)
            )
        ).scalars().all()
        creds = (
            await session.execute(select(TaskCredential).where(TaskCredential.task_id == task_id))
        ).scalars().all()
        fact_nodes = (
            await session.execute(
                select(FusionGraphNode)
                .where(FusionGraphNode.task_id == task_id, FusionGraphNode.kind == "fact")
                .order_by(FusionGraphNode.created_at.desc())
                .limit(20)
            )
        ).scalars().all()

        cand_urls = _extract_candidate_urls_from_task(task, list(targets))
        hosts = [normalize_host(u) for u in cand_urls if normalize_host(u)]
        matrix = compute_coverage_matrix(list(intents), list(findings), hosts=hosts)

        digests = await asyncio.to_thread(list_task_digests, task_id, limit=20)
        archived_ids = await asyncio.to_thread(get_archived_intent_ids, task_id)

        hot_facts: list[str] = [str(fn.label or "").strip()[:200] for fn in fact_nodes if str(fn.label or "").strip()]
        hot_refs: list[str] = []
        for it in intents:
            if str(it.id) in archived_ids:
                continue
            for fc in (it.facts or []):
                if fc and str(fc) not in hot_facts:
                    hot_facts.append(str(fc)[:200])
            if it.reflection:
                rs = it.reflection.get("summary", "") if isinstance(it.reflection, dict) else str(it.reflection)
                if rs:
                    hot_refs.append(f"[{it.host or it.target_url} / {it.dimension}] {rs[:200]}")

        disc_blocks = [
            b
            for b in (
                render_program_profile_block(task.program_profile),
                render_credentials_prompt_block(list(creds)),
            )
            if b
        ]
        bundle = build_tiered_context_bundle(
            task_name=task.name,
            candidate_urls=cand_urls,
            coverage_matrix=matrix,
            active_intent_count=sum(1 for x in intents if x.state in ("open", "running")),
            completed_intent_count=sum(1 for x in intents if x.state in ("done", "exhausted", "blocked", "stopped")),
            findings_count=len(findings),
            planner_todos=list(task.planner_todo or []),
            hot_facts=hot_facts,
            hot_reflections=hot_refs,
            digests=digests,
            discipline_blocks=disc_blocks,
        )
        return {
            "ok": True,
            "task_id": task_id,
            "total_bytes": bundle["total_bytes"],
            "layers": bundle["layers"],
            "digests": digests,
        }


@router.post("/tasks/{task_id}/compact-graph")
async def trigger_task_graph_compaction(
    task_id: str,
    body: CompactGraphBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(
        compact_exploration_graph,
        task_id,
        hot_keep=body.hot_keep,
        min_batch=body.min_batch,
        force=body.force,
    )
    return res


@router.get("/tasks/{task_id}/digests")
async def get_task_digests_api(
    task_id: str,
    request: Request,
    limit: int = Query(default=30, ge=1, le=200),
) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(list_task_digests, task_id, limit=limit)
    return {"ok": True, "items": items, "count": len(items)}


@router.get("/digests/{digest_id}/expand")
async def expand_digest_api(
    digest_id: str,
    request: Request,
    task_id: str = Query(default=""),
) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(expand_graph_digest_sync, digest_id, task_id=task_id)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "冷图节点不存在")
    return res


@router.get("/tasks/{task_id}/sibling-traces")
async def search_sibling_traces_api(
    task_id: str,
    request: Request,
    keyword: str = Query(default=""),
    host: str = Query(default=""),
    limit: int = Query(default=20, ge=1, le=40),
) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(
        query_sibling_traces_sync,
        task_id=task_id,
        keyword=keyword,
        host=host,
        limit=limit,
    )


# ---------- 2. 双层成本预算网关与双向 Reflection 经验库 ----------

@router.get("/tasks/{task_id}/budget")
async def get_task_budget_api(
    task_id: str,
    request: Request,
    intent_id: str = Query(default=""),
) -> dict[str, Any]:
    _require_non_observer(request)
    async with SessionLocal() as session:
        task = await session.get(Task, task_id)
        prof = dict(task.program_profile or {}) if task else None
    gate = await asyncio.to_thread(
        evaluate_budget_gate,
        task_id,
        intent_id=intent_id,
        program_profile=prof,
    )
    return {"ok": True, **gate}


@router.put("/tasks/{task_id}/budget")
async def update_task_budget_api(
    task_id: str,
    body: BudgetPolicyBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    policy = await asyncio.to_thread(
        upsert_task_budget_policy,
        task_id,
        body.model_dump(),
    )
    async with SessionLocal() as session:
        task = await session.get(Task, task_id)
        if task is not None:
            prof = dict(task.program_profile or {})
            prof["budget"] = {k: v for k, v in policy.items() if k not in ("task_id", "updated_at")}
            task.program_profile = prof
            await session.commit()
    gate = await asyncio.to_thread(evaluate_budget_gate, task_id)
    return {"ok": True, "policy": policy, "gate": gate}


@router.get("/reflections")
async def list_reflections_api(
    request: Request,
    task_id: str = Query(default=""),
    host: str = Query(default=""),
    dimension: str = Query(default=""),
    terminal_state: str = Query(default=""),
    limit: int = Query(default=40, ge=1, le=100),
) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(
        query_reflection_entries,
        task_id=task_id,
        host=host,
        dimension=dimension,
        terminal_state=terminal_state,
        limit=limit,
    )
    return {"ok": True, "items": items, "count": len(items)}


# ---------- 3. 确定性漏洞回归重放库（Baseline + Proof） ----------

@router.get("/regressions")
async def list_regressions_api(
    request: Request,
    task_id: str = Query(default=""),
    status: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=300),
) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(
        list_finding_regressions,
        task_id=task_id,
        status=status,
        limit=limit,
    )
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/regressions/sync")
async def sync_regressions_api(body: SyncRegressionsBody, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(
        sync_regressions_from_findings,
        task_id=body.task_id,
        finding_id=body.finding_id,
        limit=body.limit,
    )


@router.post("/regressions/{regression_id}/replay")
async def replay_single_regression_api(
    regression_id: str,
    request: Request,
    allow_write: bool = Query(default=False),
) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(replay_finding_regression, regression_id, allow_write=allow_write)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "回归重放失败")
    return res


@router.post("/regressions/replay-batch")
async def replay_batch_regressions_api(body: ReplayBatchBody, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(
        replay_batch_regressions,
        task_id=body.task_id,
        status_filter=body.status_filter,
        limit=body.limit,
        allow_write=body.allow_write,
    )


# ---------- 4. 内置靶场评测基准（Benchmark Harness） ----------

@router.get("/benchmark/scenarios")
async def get_benchmark_scenarios_api(request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    items = list_benchmark_scenarios()
    return {"ok": True, "items": items, "count": len(items)}


@router.get("/benchmark/runs")
async def get_benchmark_runs_api(
    request: Request,
    limit: int = Query(default=30, ge=1, le=100),
) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(list_benchmark_runs, limit=limit)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/benchmark/run")
async def execute_benchmark_run_api(body: RunBenchmarkBody, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    try:
        report = await asyncio.to_thread(
            run_benchmark_suite,
            name=body.name,
            mode=body.mode,
            scenario_ids=body.scenario_ids,
            max_tokens_budget=body.max_tokens_budget,
        )
        return {"ok": True, "run": report}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/benchmark/compare")
async def compare_benchmark_runs_api(
    request: Request,
    run_a: str = Query(..., min_length=4),
    run_b: str = Query(..., min_length=4),
) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(compare_benchmark_runs, run_a, run_b)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "对比失败")
    return res
