"""融合层 API：目标闸门 / 证据闸门 / 范围守卫 / 情报时间流 / 技能速查。

统一挂在 ``/api/fusion`` 前缀下，由 main.py 的全局鉴权中间件自动纳管
（observer 令牌同样走 protected_path 的既有规则）。本模块只做编排，
所有判定逻辑都在 app/fusion/ 的纯函数里，便于离线单测。
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    ExplorationIntent, Finding, FusionGoal, FusionGraphEdge, FusionGraphNode, FusionTraffic,
    GlobalAsset, Intel, Review, Target, Task, TaskEvent, to_cst_iso,
)
from app.db.session import get_session
from app.settings_service import effective_settings, update_settings
from app.fusion import (
    config, docx_report, evidence_gate, goal_gate, graphs,
    intercept, retest, role_router, scope_guard, traffic_ledger, vulnintel,
)

router = APIRouter(prefix="/api/fusion", tags=["fusion"])


class EvidenceCheckReq(BaseModel):
    finding: dict[str, Any] | list[dict[str, Any]] = Field(default_factory=dict)


class ScopeCheckReq(BaseModel):
    target: str = ""
    scope: dict[str, Any] = Field(default_factory=dict)


class GoalsReq(BaseModel):
    goals: list[dict[str, Any]] = Field(default_factory=list)


class GoalSuggestReq(BaseModel):
    task_id: str = ""
    name: str = ""
    src_type: str = ""
    vuln_types: list[str] = Field(default_factory=list)
    targets: list[Any] = Field(default_factory=list)
    fofa_query: str = ""


class IntelMatchReq(BaseModel):
    technologies: list[str] = Field(default_factory=list)
    include_unaffected: bool = False


class InterceptCheckReq(BaseModel):
    command: str = ""
    tool: str = "run_shell"
    cwd: str = ""
    src_type: str = "edusrc"
    task_id: str = ""
    forbidden_ops: list[str] = Field(default_factory=list)
    record: bool = True


class InterceptDecideReq(BaseModel):
    decision: str
    note: str = ""


class RetestCreateReq(BaseModel):
    mode: str = "manual"
    status: str = "reproduced"
    url: str = ""
    method: str = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    match_text: str = ""
    status_code: int = 0
    response_excerpt: str = ""
    notes: str = ""


def _goal_to_dict(row: FusionGoal) -> dict:
    return {
        "id": row.id,
        "goal_key": row.goal_key,
        "title": row.title,
        "criteria": row.criteria,
        "kind": row.kind,
        "match": row.match_terms or [],
        "status": row.status,
        "evidence_ref": row.evidence_ref,
        "updated_at": to_cst_iso(row.updated_at),
    }


def _finding_to_dict(row: Finding) -> dict:
    return {
        "id": row.id,
        "title": row.title,
        "vuln_type": row.vuln_type,
        "severity_claimed": row.severity_claimed,
        "target_url": row.target_url,
        "owner": row.owner,
        "description": row.description,
        "affected_scope": row.affected_scope,
        "poc": row.poc,
        "poc_http": row.poc_http,
        "raw_request": row.raw_request,
        "raw_response": row.raw_response,
        "steps": row.steps or [],
        "evidence": row.evidence or {},
        "kill_chain": row.kill_chain or [],
    }


def _task_scope(task: Task | None) -> dict:
    if task is None:
        return {"roots": [], "sources": [], "cidrs": [], "company": ""}
    roots: list[str] = []
    for item in task.manual_targets or []:
        raw = item if isinstance(item, str) else str((item or {}).get("url") or (item or {}).get("host") or "")
        host = scope_guard.normalize_host(raw)
        if host:
            roots.append(scope_guard.root_domain(host))
    return {
        "roots": sorted(set(roots)),
        "sources": [],
        "cidrs": [],
        "company": task.name or "",
    }


@router.get("/status")
async def fusion_status(session: AsyncSession = Depends(get_session)):
    """融合层总览：生效配置 + 目标/情报计数。不回传任何密钥明文。"""
    goals = (await session.execute(select(func.count()).select_from(FusionGoal))).scalar() or 0
    feeds = (await session.execute(
        select(func.count()).select_from(Intel).where(Intel.kind == vulnintel.INTEL_KIND)
    )).scalar() or 0
    return {
        "config": config.public_config(),
        "goal_count": goals,
        "intel_feed_count": feeds,
        "role_routing": role_router.role_routing_table(),
        "modules": [
            {"id": "goal_gate", "name": "目标闸门", "desc": "目标 + 可核验验收标准 + 诚实终态"},
            {"id": "evidence_gate", "name": "证据闸门", "desc": "机械凭据门禁 + L1-L4 影响分级"},
            {"id": "scope_guard", "name": "范围守卫", "desc": "own/source/foreign 写回分类"},
            {"id": "vulnintel", "name": "情报时间流", "desc": "CVE/KEV 同步 + 指纹反向匹配"},
            {"id": "role_router", "name": "角色路由", "desc": "按角色配模型 + 技能速查注入"},
            {"id": "graphs", "name": "双图架构", "desc": "资产图 × 探索图 + 血缘回溯 + 覆盖度"},
            {"id": "traffic", "name": "流量留痕", "desc": "逐请求 JSONL + baseline/proof/verification/supporting 四类绑定"},
            {"id": "docx_report", "name": "公文报告", "desc": "封面/目录域/页眉页脚/证据链/修复路线图"},
            {"id": "intercept", "name": "三层拦截", "desc": "deny / judge / ask 窄视野裁决与人工审批队列"},
            {"id": "retest", "name": "复测闭环", "desc": "手动登记与安全 HTTP 只读探测，联动公文报告"},
        ],
    }


@router.get("/skill-index")
async def skill_index():
    entries = [dict(x) for x in role_router.load_skill_entries()]
    return {"count": len(entries), "entries": entries, "block": role_router.skill_index_block(entries)}


@router.post("/evidence/check")
async def evidence_check(req: EvidenceCheckReq):
    """试算一条或一批 finding 能否通过证据闸门；不落库、不拦截真实提交。"""
    if isinstance(req.finding, list):
        return evidence_gate.evaluate_findings(req.finding)
    return evidence_gate.check_finding(req.finding)


@router.post("/scope/check")
async def scope_check(req: ScopeCheckReq):
    scope = scope_guard.normalize_scope(req.scope)
    return scope_guard.check_writeback(req.target, scope)


@router.get("/goals/{task_id}")
async def list_goals(task_id: str, session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(FusionGoal).where(FusionGoal.task_id == task_id).order_by(FusionGoal.created_at)
    )).scalars().all()
    return {"task_id": task_id, "goals": [_goal_to_dict(r) for r in rows]}


@router.put("/goals/{task_id}")
async def save_goals(task_id: str, req: GoalsReq, session: AsyncSession = Depends(get_session)):
    """整批替换目标；验收标准不合规直接 400，不留半成品。"""
    normalized, errors = goal_gate.validate_goals(req.goals)
    if errors:
        raise HTTPException(status_code=400, detail={"errors": errors})
    task = (await session.execute(select(Task).where(Task.id == task_id))).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    await session.execute(delete(FusionGoal).where(FusionGoal.task_id == task_id))
    for g in normalized:
        session.add(FusionGoal(
            task_id=task_id,
            goal_key=g["id"],
            title=g["title"],
            criteria=g["criteria"],
            kind=g["kind"],
            match_terms=g["match"],
            status=g["status"],
            evidence_ref=g["evidence_ref"],
        ))
    await session.commit()
    return {"ok": True, "task_id": task_id, "saved": len(normalized), "scope": _task_scope(task)}


@router.post("/goals/{task_id}/evaluate")
async def evaluate_goals(task_id: str, session: AsyncSession = Depends(get_session)):
    """用本任务已提交的 finding 逐条核对目标，返回诚实终态。"""
    goal_rows = (await session.execute(
        select(FusionGoal).where(FusionGoal.task_id == task_id)
    )).scalars().all()
    if not goal_rows:
        return {"task_id": task_id, "configured": False, "summary": "未设置目标", "terminal_state": "incomplete"}
    finding_rows = (await session.execute(
        select(Finding).where(Finding.task_id == task_id)
    )).scalars().all()
    goals = [{
        "id": r.goal_key, "title": r.title, "criteria": r.criteria, "kind": r.kind,
        "match": r.match_terms or [], "status": r.status, "evidence_ref": r.evidence_ref,
    } for r in goal_rows]
    result = goal_gate.evaluate(goals, [_finding_to_dict(f) for f in finding_rows])
    result.update({"task_id": task_id, "configured": True, "finding_count": len(finding_rows)})
    return result


@router.post("/goals/suggest")
async def suggest_goals_api(req: GoalSuggestReq, session: AsyncSession = Depends(get_session)):
    """按任务类型、漏洞方向与目标域名智能拆解可核验验收目标。"""
    ctx: dict[str, Any] = {
        "name": req.name,
        "src_type": req.src_type,
        "vuln_types": list(req.vuln_types or []),
        "targets": list(req.targets or []),
        "fofa_query": req.fofa_query,
    }
    if req.task_id:
        task = (await session.execute(select(Task).where(Task.id == req.task_id))).scalar_one_or_none()
        if task is not None:
            ctx["name"] = ctx["name"] or (task.name or "")
            ctx["src_type"] = req.src_type or (task.src_type or "edusrc")
            ctx["vuln_types"] = ctx["vuln_types"] or list(task.vuln_types or [])
            ctx["targets"] = ctx["targets"] or list(task.manual_targets or [])
            ctx["fofa_query"] = ctx["fofa_query"] or (task.fofa_query or "")
    ctx["src_type"] = ctx["src_type"] or "edusrc"
    goals = goal_gate.suggest_goals(ctx)
    return {"goals": goals, "count": len(goals)}


@router.get("/intel/recent")
async def intel_recent(
    limit: int = Query(50, ge=1, le=200),
    sort: str = "recent",
    kev_only: bool = False,
    min_epss: float = Query(0.0, ge=0.0, le=1.0),
    session: AsyncSession = Depends(get_session),
):
    rows = (await session.execute(
        select(Intel).where(Intel.kind == vulnintel.INTEL_KIND).order_by(Intel.last_seen.desc()).limit(500)
    )).scalars().all()
    items: list[dict[str, Any]] = []
    for r in rows:
        payload = r.payload or {}
        items.append({
            "cve_id": payload.get("cve_id", ""),
            "cvss": payload.get("cvss", 0),
            "kev": bool(payload.get("kev", False)),
            "epss": float(payload.get("epss") or 0.0),
            "epss_percentile": float(payload.get("epss_percentile") or 0.0),
            "products": payload.get("products", []),
            "match_key": r.match_key,
            "summary": r.summary,
            "last_seen": to_cst_iso(r.last_seen),
        })
    if kev_only:
        items = [it for it in items if it["kev"]]
    if min_epss > 0:
        items = [it for it in items if float(it.get("epss") or 0) >= min_epss]
    sort_key = str(sort or "recent").strip().lower()
    if sort_key == "risk":
        items.sort(key=lambda it: (1 if it["kev"] else 0, float(it["epss"] or 0), float(it["cvss"] or 0)), reverse=True)
    elif sort_key == "epss":
        items.sort(key=lambda it: (float(it["epss"] or 0), float(it["cvss"] or 0)), reverse=True)
    elif sort_key == "cvss":
        items.sort(key=lambda it: (float(it["cvss"] or 0), float(it["epss"] or 0)), reverse=True)
    else:
        sort_key = "recent"
    return {"items": items[:limit], "total": len(items), "sort": sort_key}


@router.post("/intel/sync")
async def intel_sync(session: AsyncSession = Depends(get_session)):
    """手动触发一次 CVE 时间流同步并落库；网络失败时明确回报，不静默。"""
    return await vulnintel.sync_and_store(session)


@router.post("/intel/match")
async def intel_match(req: IntelMatchReq, session: AsyncSession = Depends(get_session)):
    """资产指纹 → CVE 反查，产出可注入 prompt 的 hint。"""
    rows = (await session.execute(
        select(Intel).where(Intel.kind == vulnintel.INTEL_KIND).limit(500)
    )).scalars().all()
    entries = [{
        "cve_id": (r.payload or {}).get("cve_id", ""),
        "cvss": (r.payload or {}).get("cvss", 0),
        "kev": (r.payload or {}).get("kev", False),
        "epss": (r.payload or {}).get("epss", 0.0),
        "epss_percentile": (r.payload or {}).get("epss_percentile", 0.0),
        "products": (r.payload or {}).get("products", []) + [r.match_key or ""],
        "version_ranges": (r.payload or {}).get("version_ranges", []),
        "summary": r.summary or "",
    } for r in rows]
    hints = vulnintel.match_fingerprint(
        entries,
        req.technologies,
        include_unaffected=req.include_unaffected,
    )
    return {"count": len(hints), "hints": hints}


# ===========================================================================
# 后续模块：前端可写配置 / 双图架构 / 流量留痕 / 公文级报告
# ===========================================================================

class FusionConfigReq(BaseModel):
    config: dict[str, Any] = Field(default_factory=dict)


class TrafficImportReq(BaseModel):
    task_id: str
    work_dir: str = ""


class TrafficBindReq(BaseModel):
    finding_id: str
    traffic_ids: list[str] = Field(default_factory=list)
    role: str = "supporting"
    note: str = ""


def _overlay() -> dict:
    raw = (effective_settings().get("defaults") or {}).get("fusion") or {}
    return raw if isinstance(raw, dict) else {}


def _require(module: str) -> None:
    """写操作前读开关：关闭时明确 409，避免前端点了没反应却找不到原因。

    只读接口（GET 图 / 列表 / 报告模型预览）不受开关影响，方便排障与取数。
    """
    cfg = config.load_config()
    enabled = {"graphs": cfg.graphs_enabled, "report": cfg.report_enabled}.get(module, True)
    if not enabled:
        raise HTTPException(status_code=409, detail=f"融合层模块 {module} 已在配置中关闭")


def _node_dict(row: FusionGraphNode) -> dict:
    return {"id": row.id, "graph": row.graph, "kind": row.kind, "label": row.label,
            "ref_id": row.ref_id, "payload": row.payload or {}}


def _edge_dict(row: FusionGraphEdge) -> dict:
    return {"id": row.id, "kind": row.kind, "src": row.src, "dst": row.dst}


def _traffic_dict(row: FusionTraffic) -> dict:
    notes = row.notes or ""
    return {"id": row.id, "role": row.role, "method": row.method, "url": row.url,
            "status_code": row.status_code, "request_head": row.request_head,
            "response_head": row.response_head, "body": row.body or "",
            "body_len": int(row.body_len or len(row.body or "")),
            "body_sha256": row.body_sha256,
            "body_blob_sha": getattr(row, "body_blob_sha", "") or "",
            "notes": notes, "has_passive_alert": "被动敏感命中" in notes,
            "evidence_version": int(row.evidence_version or 0),
            "finding_id": row.finding_id, "created_at": to_cst_iso(row.created_at)}


def _discover_traffic_dirs() -> list[str]:
    """自动发现工作区里由 executor 写下的 fusion_traffic.jsonl 所在目录。"""
    import os
    from pathlib import Path
    roots = [os.getenv("WORKER_WORK_ROOT", ""), str(Path.cwd() / "data"), str(Path.cwd() / "work")]
    out: list[str] = []
    for raw in roots:
        if not raw:
            continue
        p = Path(raw)
        if not p.exists():
            continue
        try:
            for f in list(p.glob("**/" + traffic_ledger.JSONL_NAME))[:40]:
                out.append(str(f.parent))
        except OSError:
            continue
    return sorted(set(out))[:40]


@router.get("/config")
async def get_fusion_config():
    """当前生效配置 + DB 覆盖值；密钥只回显是否已配置。"""
    ov = _overlay()
    return {"config": config.public_config(), "overlay": ov, "source": "db" if ov else "env"}


@router.put("/config")
async def put_fusion_config(req: FusionConfigReq, session: AsyncSession = Depends(get_session)):
    """融合页保存配置：白名单收敛后写入 SystemSettings.defaults.fusion，并刷新缓存。"""
    patch = config.writable_patch(req.config)
    if not patch:
        raise HTTPException(status_code=400, detail="没有可保存的有效配置项")
    # defaults 是整键覆盖：先合并旧 overlay，保证只提交部分字段时不丢已有配置
    merged = {**_overlay(), **patch}
    await update_settings(session, {"defaults": {"fusion": merged}})
    return {"ok": True, "saved": patch, "overlay": merged, "config": config.public_config()}


@router.post("/graphs/{task_id}/rebuild")
async def rebuild_graph(task_id: str, session: AsyncSession = Depends(get_session)):
    """从主表旁路重建双图（幂等整批替换），不改任何主数据。"""
    _require("graphs")
    task = (await session.execute(select(Task).where(Task.id == task_id))).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    targets = (await session.execute(select(Target).where(Target.task_id == task_id))).scalars().all()
    goal_rows = (await session.execute(select(FusionGoal).where(FusionGoal.task_id == task_id))).scalars().all()
    findings = (await session.execute(select(Finding).where(Finding.task_id == task_id))).scalars().all()
    intent_rows = (await session.execute(select(ExplorationIntent).where(ExplorationIntent.task_id == task_id))).scalars().all()
    global_asset_rows = (await session.execute(select(GlobalAsset).order_by(GlobalAsset.last_seen.desc()).limit(300))).scalars().all()
    events = (await session.execute(
        select(TaskEvent).where(TaskEvent.task_id == task_id).order_by(TaskEvent.id.desc()).limit(200)
    )).scalars().all()

    tdicts = [{"id": t.id, "url": t.url, "host": t.host, "ip": t.ip, "title": t.title} for t in targets]
    for ga in global_asset_rows:
        if task_id in (ga.task_ids or []):
            tdicts.append({
                "id": ga.id,
                "url": ga.value if str(ga.value or "").startswith(("http://", "https://")) else "",
                "host": ga.host,
                "ip": ga.ip,
                "title": ga.title,
            })
    gdicts = [{"id": g.goal_key, "title": g.title, "criteria": g.criteria} for g in goal_rows]
    fdicts = [_finding_to_dict(f) for f in findings]
    edicts = [{"kind": e.kind, "message": e.message} for e in events]
    asset_nodes, asset_edges = graphs.asset_nodes(tdicts)
    explore_nodes, explore_edges, _ = graphs.exploration_nodes(gdicts, fdicts, edicts, intents=list(intent_rows))
    # 覆盖边：已完成目标对应的 endpoint 节点记一条 covers
    for t in targets:
        if t.status not in ("done", "skipped"):
            continue
        host = scope_guard.normalize_host(t.host or t.url)
        ep = next((n for n in asset_nodes if n["kind"] == "endpoint" and n["label"].startswith(host)), None)
        if ep:
            asset_edges.append({"kind": "covers", "src": "coverage", "dst": ep["id"]})
    nodes = asset_nodes + explore_nodes
    edges = asset_edges + explore_edges

    await session.execute(delete(FusionGraphEdge).where(FusionGraphEdge.task_id == task_id))
    await session.execute(delete(FusionGraphNode).where(FusionGraphNode.task_id == task_id))
    for n in nodes:
        scoped_nid = graphs.node_id(task_id, n["id"])
        session.add(FusionGraphNode(task_id=task_id, **{**n, "id": scoped_nid}))
    for e in edges:
        session.add(
            FusionGraphEdge(
                task_id=task_id,
                kind=e["kind"],
                src=graphs.node_id(task_id, e["src"]),
                dst=graphs.node_id(task_id, e["dst"]),
            )
        )
    await session.commit()
    return {"ok": True, "task_id": task_id, "nodes": len(nodes), "edges": len(edges),
            "coverage": graphs.coverage(nodes, edges)}


@router.get("/graphs/{task_id}")
async def get_graph(task_id: str, session: AsyncSession = Depends(get_session)):
    nodes = (await session.execute(select(FusionGraphNode).where(FusionGraphNode.task_id == task_id))).scalars().all()
    edges = (await session.execute(select(FusionGraphEdge).where(FusionGraphEdge.task_id == task_id))).scalars().all()
    nd, ed = [_node_dict(n) for n in nodes], [_edge_dict(e) for e in edges]
    return {"task_id": task_id, "nodes": nd, "edges": ed, "coverage": graphs.coverage(nd, ed),
            "asset_kinds": list(graphs.ASSET_KINDS), "edge_kinds": list(graphs.EDGE_KINDS)}


@router.get("/graphs/{task_id}/lineage")
async def graph_lineage(task_id: str, node_id: str = Query(""),
                        direction: str = Query("both", pattern="^(backward|forward|both)$"),
                        session: AsyncSession = Depends(get_session)):
    nodes = (await session.execute(select(FusionGraphNode).where(FusionGraphNode.task_id == task_id))).scalars().all()
    edges = (await session.execute(select(FusionGraphEdge).where(FusionGraphEdge.task_id == task_id))).scalars().all()
    return {"task_id": task_id, "node_id": node_id, "direction": direction,
            "chain": graphs.lineage([_node_dict(n) for n in nodes], [_edge_dict(e) for e in edges],
                                    node_id, direction=direction)}


@router.get("/traffic/search")
async def traffic_search(
    q: str = Query(default=""),
    task_id: str = "",
    limit: int = Query(default=50, ge=1, le=200),
):
    """实证流量库全文检索（SQLite FTS5 trigram，短词或不可用时 LIKE 兜底）。"""
    from app.fusion import traffic_fts

    return await asyncio.to_thread(traffic_fts.search_traffic, q, task_id=task_id, limit=limit)


@router.get("/traffic/discover")
async def traffic_discover():
    return {"dirs": _discover_traffic_dirs()}


@router.post("/traffic/import")
async def traffic_import(req: TrafficImportReq, session: AsyncSession = Depends(get_session)):
    """把 executor 写下的 JSONL 导入流量台账（按 sha256+url 幂等）。"""
    dirs = [req.work_dir] if req.work_dir else _discover_traffic_dirs()
    rows: list[dict] = []
    for d in dirs:
        rows.extend(traffic_ledger.read_jsonl(d))
    built = traffic_ledger.build_db_rows(rows, req.task_id)
    imported = 0
    for row in built:
        exists = (await session.execute(
            select(FusionTraffic.id).where(
                FusionTraffic.task_id == req.task_id,
                FusionTraffic.body_sha256 == row["body_sha256"],
                FusionTraffic.url == row["url"],
            )
        )).scalar_one_or_none()
        if exists:
            continue
        session.add(FusionTraffic(**row))
        imported += 1
    await session.commit()
    return {"ok": True, "scanned_dirs": dirs, "scanned_rows": len(rows),
            "unique_rows": len(built), "imported": imported}


@router.get("/traffic/{task_id}")
async def traffic_list(task_id: str, limit: int = Query(100, ge=1, le=500),
                       session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(FusionTraffic).where(FusionTraffic.task_id == task_id)
        .order_by(FusionTraffic.created_at.desc()).limit(limit)
    )).scalars().all()
    items = [_traffic_dict(r) for r in rows]
    grouped = {role: [i for i in items if i["role"] == role] for role in traffic_ledger.ROLES}
    return {"items": items, "count": len(items), "grouped": grouped}


@router.post("/traffic/bind")
async def traffic_bind(req: TrafficBindReq, session: AsyncSession = Depends(get_session)):
    exists = (await session.execute(
        select(Finding.id).where(Finding.id == req.finding_id)
    )).scalar_one_or_none()
    if not exists:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    role = req.role if req.role in traffic_ledger.ROLES else "supporting"
    note = str(req.note or "").strip()[:300]
    updated = 0
    for tid in req.traffic_ids:
        row = (await session.execute(select(FusionTraffic).where(FusionTraffic.id == tid))).scalar_one_or_none()
        if row:
            row.finding_id = req.finding_id
            row.role = role
            if note:
                prev = (row.notes or "").strip()
                row.notes = (f"{prev} | 绑定备注: {note}" if prev else f"绑定备注: {note}")[:2000]
            row.evidence_version = int(row.evidence_version or 0) + 1
            updated += 1
    await session.commit()
    return {"ok": True, "updated": updated, "role": role}


async def _build_report_model(session: AsyncSession, finding_id: str) -> dict:
    f = (await session.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if f is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    review = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    goals = (await session.execute(select(FusionGoal).where(FusionGoal.task_id == f.task_id))).scalars().all()
    gdicts = [{"id": g.goal_key, "title": g.title, "criteria": g.criteria, "kind": g.kind,
               "match": g.match_terms or [], "status": g.status} for g in goals]
    evaluation = goal_gate.evaluate(gdicts, [_finding_to_dict(f)]) if gdicts else {}
    trs = (await session.execute(
        select(FusionTraffic).where(FusionTraffic.finding_id == finding_id).limit(100)
    )).scalars().all()
    review_dict = None
    if review:
        review_dict = {"verdict": review.verdict, "severity_final": review.severity_final,
                      "reviewer_notes": review.reviewer_notes, "reproduced": review.reproduced}
    return docx_report.build_report_model(_finding_to_dict(f), review_dict, evaluation,
                                          [_traffic_dict(t) for t in trs],
                                          {"org": f.owner or "—"})


@router.get("/report/model/{finding_id}")
async def report_model(finding_id: str, session: AsyncSession = Depends(get_session)):
    _require("report")
    model = await _build_report_model(session, finding_id)
    return {"finding_id": finding_id, "model": model,
            "sections": ["执行摘要", "目标达成情况", "漏洞详情", "复现步骤与 PoC",
                         "流量证据链", "复测记录", "修复路线图", "附录"]}


@router.get("/report/docx/{finding_id}")
async def report_docx(finding_id: str, session: AsyncSession = Depends(get_session)):
    _require("report")
    model = await _build_report_model(session, finding_id)
    data = docx_report.build_public_docx_bytes(model)
    # Starlette 的响应头按 latin-1 编码：中文标题直接进 filename 会抛 UnicodeEncodeError
    # 让整个下载 500。这里与 findings.py 的导出保持一致，ASCII 名作兼容回退，
    # 另附 RFC 5987 的 filename* 保留中文名（前端 downloadFile 会优先解它）。
    from urllib.parse import quote

    ascii_name = f"riddle-report-{finding_id[:8]}.docx"
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in model["title"])[:40].strip("_") or "report"
    quoted = quote(f"riddle_{safe}.docx")
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quoted}'},
    )


@router.get("/report/task/{task_id}/model")
async def report_task_model(task_id: str, session: AsyncSession = Depends(get_session)):
    _require("report")
    model, _ = await _build_task_report_model(session, task_id)
    return {"task_id": task_id, "model": model}


@router.get("/report/task/{task_id}/docx")
async def report_task_docx(task_id: str, session: AsyncSession = Depends(get_session)):
    _require("report")
    model, _ = await _build_task_report_model(session, task_id)
    data = docx_report.build_task_docx_bytes(model)
    from urllib.parse import quote

    ascii_name = f"riddle-task-report-{task_id[:8]}.docx"
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in model["title"])[:40].strip("_") or "task"
    quoted = quote(f"riddle_{safe}.docx")
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quoted}'},
    )


@router.post("/report/task/{task_id}/finalize")
async def report_task_finalize(task_id: str, session: AsyncSession = Depends(get_session)):
    """自动收尾：生成任务证据包（报告 + blob + 复现脚本 + 清理报告 + HMAC 清单）并落盘。"""
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    from app.fusion import evidence_pack

    return await asyncio.to_thread(evidence_pack.finalize_task_bundle, task_id)


@router.get("/report/task/{task_id}/evidence-pack")
async def report_task_evidence_pack(task_id: str, session: AsyncSession = Depends(get_session)):
    """下载任务可验证证据包 zip（含 manifest 签名与逐文件 sha256）。"""
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    from app.fusion import evidence_pack

    res = await asyncio.to_thread(evidence_pack.build_task_bundle_bytes, task_id)
    data = res["zip_bytes"]
    ascii_name = f"riddle-evidence-pack-{task_id[:8]}.zip"
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{ascii_name}"'},
    )


@router.get("/report/task/{task_id}/src-drafts")
async def report_task_src_drafts(
    task_id: str,
    include_pending: bool = Query(default=False),
    session: AsyncSession = Depends(get_session),
):
    """生成任务 SRC 提交草稿列表（默认仅 accepted 且未被人工拒绝；仅草稿不自动外发）。"""
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    from app.fusion import src_draft

    return await asyncio.to_thread(src_draft.build_task_src_drafts, task_id, include_pending=include_pending)


async def _build_task_report_model(session: AsyncSession, task_id: str) -> tuple[dict, Task | None]:
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    findings = (await session.execute(
        select(Finding).where(Finding.task_id == task_id, Finding.status != "superseded")
        .order_by(Finding.created_at.asc())
    )).scalars().all()
    reviews = {
        rv.finding_id: rv
        for rv in (await session.execute(
            select(Review).where(Review.finding_id.in_([f.id for f in findings] or [""]))
        )).scalars().all()
    } if findings else {}
    traffic_by_f: dict[str, list[dict]] = {}
    if findings:
        for tf in (await session.execute(
            select(FusionTraffic).where(FusionTraffic.finding_id.in_([f.id for f in findings]))
        )).scalars().all():
            traffic_by_f.setdefault(tf.finding_id, []).append(_traffic_dict(tf))
    finding_dicts: list[dict] = []
    for f in findings:
        rv = reviews.get(f.id)
        item = _finding_to_dict(f)
        item.update({
            "severity": (rv.severity_final if rv and rv.severity_final else f.severity_claimed),
            "status": f.status,
            "review_verdict": (rv.verdict if rv else "") or "待复审",
            "traffic": traffic_by_f.get(f.id, []),
        })
        finding_dicts.append(item)
    goals = (await session.execute(select(FusionGoal).where(FusionGoal.task_id == task_id))).scalars().all()
    gdicts = [{"id": g.goal_key, "title": g.title, "criteria": g.criteria, "kind": g.kind,
               "match": g.match_terms or [], "status": g.status, "evidence_ref": g.evidence_ref} for g in goals]
    goals_eval = goal_gate.evaluate(gdicts, finding_dicts) if gdicts else {}
    model = docx_report.build_task_report_model(
        {"name": task.name or "渗透测试汇总报告", "status": task.status or "", "owner": task.name or ""},
        finding_dicts,
        goals_eval,
        {"org": (task.name or "—")[:60], "subtitle": "安全测试汇总报告"},
    )
    return model, task


# ===========================================================================
# 差距补齐：命令三层拦截与审批队列 / 漏洞复测闭环
# ===========================================================================

@router.post("/intercept/check")
async def intercept_check(req: InterceptCheckReq):
    """按三层规则（deny / judge / ask）试算命令判定，可选记入审批台账。"""
    return intercept.evaluate_command(
        req.command,
        tool=req.tool,
        cwd=req.cwd,
        src_type=req.src_type,
        task_id=req.task_id,
        forbidden_ops=req.forbidden_ops,
        record=req.record,
    )


@router.get("/intercept/list")
async def intercept_list(task_id: str = "", status: str = ""):
    items = intercept.list_intercepts(task_id=task_id, status=status)
    return {"total": len(items), "items": items}


@router.get("/intercept/trace")
async def intercept_trace(task_id: str = "", limit: int = 50):
    """审批台账按时间正序轨迹与状态计数。"""
    return intercept.build_intercept_trace(task_id=task_id, limit=limit)


@router.post("/intercept/sweep")
async def intercept_sweep():
    """按超时策略自动收口超过 expires_at 的待审批命令。"""
    return await asyncio.to_thread(intercept.sweep_expired_intercepts)


@router.get("/intercept/review/{item_id}")
async def intercept_review(item_id: str, limit: int = 8):
    """单条待审批命令的复核上下文（含同任务历史裁决与建议）。"""
    ctx = intercept.build_review_context(item_id, limit=limit)
    if ctx is None:
        raise HTTPException(status_code=404, detail="审批项不存在")
    return ctx


@router.post("/intercept/decide/{item_id}")
async def intercept_decide(item_id: str, req: InterceptDecideReq):
    try:
        updated = intercept.decide_intercept(item_id, req.decision, req.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if updated is None:
        raise HTTPException(status_code=404, detail="审批项不存在")
    return {"ok": True, "item": updated}


@router.get("/retests/{finding_id}")
async def list_retests(finding_id: str, session: AsyncSession = Depends(get_session)):
    f = (await session.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if f is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    items = retest.get_finding_retests(f)
    return {
        "finding_id": finding_id,
        "target_url": f.target_url,
        "retests": items,
        "summary": retest.summarize_retests(items),
    }


@router.post("/retests/{finding_id}")
async def create_retest(finding_id: str, req: RetestCreateReq, session: AsyncSession = Depends(get_session)):
    f = (await session.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if f is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    mode = (req.mode or "manual").strip().lower()
    try:
        if mode == "http_probe":
            probe_url = (req.url or f.target_url or "").strip()
            entry = await asyncio.to_thread(
                retest.run_http_retest_probe,
                probe_url,
                method=req.method,
                headers=req.headers,
                match_text=req.match_text,
                notes=req.notes,
            )
        elif mode == "manual":
            entry = retest.create_manual_retest(
                req.status,
                notes=req.notes,
                status_code=req.status_code,
                url=req.url or f.target_url or "",
                method=req.method,
                response_excerpt=req.response_excerpt,
            )
        else:
            raise ValueError(f"不支持的复测方式：{mode!r}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ev = dict(f.evidence or {})
    items = list(ev.get("retests") or [])
    items.append(entry)
    ev["retests"] = items[-50:]
    f.evidence = ev

    review = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    if review is not None:
        if entry["status"] == "reproduced":
            review.reproduced = True
        elif entry["status"] == "fixed":
            review.reproduced = False
    await session.commit()
    return {
        "ok": True,
        "finding_id": finding_id,
        "item": entry,
        "retests": items[-50:],
        "summary": retest.summarize_retests(items[-50:]),
    }


@router.delete("/retests/{finding_id}/{retest_id}")
async def delete_retest(finding_id: str, retest_id: str, session: AsyncSession = Depends(get_session)):
    f = (await session.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if f is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    ev = dict(f.evidence or {})
    before = list(ev.get("retests") or [])
    after = [r for r in before if str((r or {}).get("id") or "") != retest_id]
    if len(after) == len(before):
        raise HTTPException(status_code=404, detail="复测记录不存在")
    ev["retests"] = after
    f.evidence = ev
    await session.commit()
    return {
        "ok": True,
        "finding_id": finding_id,
        "retests": after,
        "summary": retest.summarize_retests(after),
    }
