"""漏洞与审核结果 API：原始漏洞列表 / 最终结果列表(分档) / 详情 / 用户裁决。"""
from __future__ import annotations

import asyncio
import json
import os
import re
import threading
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from sqlalchemy import case, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent_runtime import AGENT_EXECUTOR, agent_semaphore
from app.agents.deepen import apply_deepen, deepen_cap_for
from app.agents.diff_score import score_differentiation
from app.agents.write_proof import looks_like_write_op
from app.settings_service import llm_client_for_task
from app.db.models import Finding, Killsweep, ReportVersion, Review, Target, Task, TaskEvent, to_cst_iso
from app.db.session import get_session
from app.events import bus
from app.killsweep_status import killsweep_retryable
from app.llm.client import LLMClient, LLMError
from app.report_export import (
    build_docx_bytes,
    build_edusrc_report_json,
    build_report_html,
    build_report_markdown,
    build_report_sections,
    score_breakdown,
)
from app.tools.executor import ToolExecutor


def _now() -> datetime:
    return datetime.now(timezone.utc)

router = APIRouter(prefix="/api", tags=["findings"])

_ASSISTANT_WELCOME = (
    "我是这份漏洞的报告助手。可以直接点下面的快捷指令，或问证据够不够交、等级虚不虚、复现怎么写。"
    "需要的话我也能再发一个请求做定向验证；润色后的标题/描述可以一键写进编辑器。"
)
_ASSISTANT_MSG_CAP = 100
_ASSISTANT_WALL_TIMEOUT = float(os.environ.get("REPORT_ASSISTANT_WALL_TIMEOUT", "300"))
_ASSISTANT_HISTORY_TURNS = int(os.environ.get("REPORT_ASSISTANT_HISTORY_TURNS", "8"))
_ASSISTANT_HISTORY_CHARS = int(os.environ.get("REPORT_ASSISTANT_HISTORY_CHARS", "1600"))
_ASSISTANT_STATIC_PREFIX = (
    "下一条消息是当前漏洞报告的裁剪上下文。已保留请求、响应、证据、攻击链、人工改稿和审核备注；"
    "先基于上下文回答。用户要润色报告时调用 propose_report_edits；只有明确要求复测时才用 http_request/run_shell。"
)
_ASSISTANT_SEVERITIES = ("严重", "高危", "中危", "低危")


def _consume_future_exception(fut) -> None:
    try:
        fut.exception()
    except (asyncio.CancelledError, Exception):
        pass


def _default_assistant_messages() -> list[dict]:
    return [{"role": "assistant", "content": _ASSISTANT_WELCOME}]


def _sanitize_assistant_messages(msgs: list | None) -> list[dict]:
    out: list[dict] = []
    for m in msgs or []:
        role = m.get("role")
        content = (m.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            out.append({"role": role, "content": content[:8000]})
    return out[-_ASSISTANT_MSG_CAP:]


def _clip_text(text: str, limit: int) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    head = max(1, int(limit * 0.65))
    tail = max(1, limit - head - 50)
    return f"{text[:head]}\n...[已截断 {len(text) - limit} 字]...\n{text[-tail:]}"


def _clip_json(value, limit: int) -> str:
    data = {} if value is None else value
    return _clip_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), limit)


def _matches_query(data: dict, q: str | None) -> bool:
    """列表搜索：对传入 dict 实际存在的字段做轻量全文匹配（跨标题、URL、类型，以及非 compact
    时的报告正文/审核理由等重字段；compact 模式下重字段已被剥离，仅匹配保留的轻字段）。"""
    needle = (q or "").strip().lower()
    if not needle:
        return True
    haystack = json.dumps(data, ensure_ascii=False, default=str).lower()
    return needle in haystack


async def _paginated_finding_list(session, q, search, compact, limit, offset, *, post=None):
    """统一列表：compact + 分页 + 全文搜索（与 submit_list/archived_list 同款语义）。

    默认（limit=0、compact=False）保持向后兼容：返回裸 list、全字段。量大时可传
    limit/offset 分页（>0 时返回 {items,has_more,limit,offset}）、compact=1 精简重字段。
    无 search 走 DB 层分页；有 search 因需跨 JSON 字段全文匹配，先全量取再过滤再切片
    （保证跨页命中，绝不因 DB offset/limit 漏搜）。post(f,r,d) 可给每行追加字段。
    """
    if limit and not search:
        q = q.offset(offset).limit(limit + 1)
    rows = (await session.execute(q)).all()

    def _mk(f, r):
        d = _finding_dict(f, r, compact=compact)
        if post:
            post(f, r, d)
        return d

    out = [_mk(f, r) for f, r in rows]
    if search:
        out = [d for d in out if _matches_query(d, search)]
        if limit:
            out = out[offset:offset + limit + 1]
    if limit:
        return {"items": out[:limit], "has_more": len(out) > limit, "limit": limit, "offset": offset}
    return out


def _diff_score_dict(f: Finding) -> dict:
    """差异化分：大众洞识别，供提交优先级参考（纯规则实时计算，不落库）。"""
    try:
        ds = score_differentiation(
            vuln_type=f.vuln_type or "",
            title=f.title or "",
            description=f.description or "",
            target_url=f.target_url or "",
            owner=f.owner or "",
            affected_scope=f.affected_scope or "",
            raw_response=f.raw_response or "",
        )
        return ds.as_dict()
    except Exception:
        return {"score": 50.0, "tier": "normal", "label": "普通", "reasons": [], "common_hits": [], "suggestions": []}


def _fusion_evidence_dict(f: Finding, r: Review | None = None) -> dict:
    """融合层 L1-L4 影响分级与机械凭据试算（纯规则实时计算，不落库）。"""
    try:
        from app.fusion.evidence_gate import check_finding_with_review
        return check_finding_with_review(f, r)
    except Exception:
        return {
            "allowed": True,
            "severity": "",
            "impact_level": "L1",
            "impact_label": "信息面（版本号/指纹/报错）",
            "required_level": None,
            "evidence": [],
            "reasons": [],
        }


def _enrich_evidence(evidence: Any, target_url: str | None) -> Any:
    """给 evidence.snapshot.screenshot 补可访问 URL（/workfiles/<safe_name>/<ref>）。

    截图文件存于 work_dir/evidence/screenshots/，由 /workfiles 安全静态服务
    （app/workfiles.py）提供，前端 <img> 同源请求自动携带令牌 cookie。目录名优先用存证时记录
    的 workdir（executor 按 target 生成），旧快照回退到 target_url 推导。
    """
    if not isinstance(evidence, dict):
        try:
            evidence = evidence.model_dump() if hasattr(evidence, "model_dump") else {}
        except Exception:
            return evidence
    snap = evidence.get("snapshot")
    if isinstance(snap, dict):
        shot = snap.get("screenshot")
        if isinstance(shot, dict) and shot.get("ref"):
            dir_name = str(shot.get("workdir") or "").strip() or None
            if not dir_name:
                dir_name = "".join(c if c.isalnum() else "_" for c in (target_url or ""))[:60]
            shot["url"] = f"/workfiles/{dir_name}/{shot['ref']}"
    return evidence


def _finding_dict(f: Finding, r: Review | None, *, compact: bool = False) -> dict:
    user_edits = r.user_edits or {} if r else {}
    item = {
        "id": f.id,
        "task_id": f.task_id,
        "target_id": f.target_id,
        "vuln_type": f.vuln_type,
        "title": f.title,
        "severity_claimed": f.severity_claimed,
        "target_url": f.target_url,
        "owner": f.owner,
        "status": f.status,
        "created_at": to_cst_iso(f.created_at),
        "llm_model": getattr(f, "llm_model", "") or "",
        "llm_base_url": getattr(f, "llm_base_url", "") or "",
        # 差异化分：大众洞识别，供提交优先级参考（纯规则实时计算，不落库）
        "diff": _diff_score_dict(f),
        # 融合层 L1-L4 影响分级与机械凭据试算（纯规则实时计算，不落库）
        "fusion_evidence": _fusion_evidence_dict(f, r),
        "review": None if not r else {
            "verdict": r.verdict,
            "confidence": r.confidence,
            "severity_final": r.severity_final,
            "score": r.score,
            "in_scope": r.in_scope,
            "is_duplicate": r.is_duplicate,
            "ignore_reasons": [] if compact else r.ignore_reasons,
            "downgrade_reasons": [] if compact else r.downgrade_reasons,
            "reproduced": r.reproduced,
            "reviewer_notes": "" if compact else r.reviewer_notes,
            "deepen_directive": "" if compact else r.deepen_directive,
            "user_status": r.user_status,
            "user_severity": r.user_severity,
            "user_notes": "" if compact else r.user_notes,
            "user_edits": (
                {"title": user_edits["title"]}
                if compact and user_edits.get("title")
                else ({} if compact else user_edits)
            ),
            "submitted": r.submitted,
            # 最终生效等级：用户调整优先，否则 AI 等级
            "effective_severity": r.user_severity or r.severity_final,
        },
    }
    if compact:
        return item
    item.update({
        "description": f.description,
        "steps": f.steps,
        "poc": f.poc,
        "poc_http": f.poc_http,
        "raw_request": f.raw_request,
        "raw_response": f.raw_response,
        "evidence": _enrich_evidence(f.evidence, f.target_url),
        "affected_scope": f.affected_scope,
        "kill_chain": f.kill_chain or [],
        "assistant_messages": _sanitize_assistant_messages(f.assistant_messages)
        if (f.assistant_messages or [])
        else _default_assistant_messages(),
        "self_check": f.self_check,
        # 写报告用的高校归属：这里先用「零阻塞」的纯 IP 查库（不做 DNS，避免拖慢列表）。
        # 域名目标的归属由 get_finding 详情接口异步补全（见 _resolve_edu_school_async）。
        "edu_school": _edu_school_fast(f.target_url),
    })
    return item


def _edu_school_fast(target_url: str | None) -> str | None:
    """零阻塞归属：仅当目标本身是 IP 时查库；域名一律返回 None（不触发 DNS）。"""
    if not target_url:
        return None
    try:
        from app.tools.edu_ip import school_name_no_dns
        return school_name_no_dns(target_url)
    except Exception:
        return None


async def _snapshot_report_version(session, f: Finding, r: Review | None,
                                   source: str = "user_edit", note: str = "") -> int:
    """把当前生效的报告字段落一份版本快照（version 按 finding 递增）。"""
    edits = (r.user_edits if r else None) or {}
    # 记录快照时刻的证据版本：改绑流量后与当前证据版本不一致即为 stale（查询失败退 0，兼容假 session/老库）
    ev_ver = 0
    try:
        from sqlalchemy import func as _sa_func
        from app.db.models import FusionTraffic as _FT
        ev_res = await session.execute(
            select(_sa_func.max(_FT.evidence_version)).where(_FT.finding_id == f.id)
        )
        scalar_fn = getattr(ev_res, "scalar", None)
        if callable(scalar_fn):
            ev_ver = int(scalar_fn() or 0)
    except Exception:
        ev_ver = 0
    snapshot = {
        "title": edits.get("title") or f.title,
        "description": edits.get("description") if edits.get("description") not in (None, "") else f.description,
        "affected_scope": edits.get("affected_scope") if edits.get("affected_scope") not in (None, "") else f.affected_scope,
        "steps": edits.get("steps") if edits.get("steps") not in (None, "") else f.steps,
        "poc": edits.get("poc") if edits.get("poc") not in (None, "") else f.poc,
        "severity": (r.user_severity or r.severity_final or f.severity_claimed) if r else f.severity_claimed,
        "user_notes": (r.user_notes if r else "") or "",
        "evidence_version": ev_ver,
    }
    last = (await session.execute(
        select(ReportVersion).where(ReportVersion.finding_id == f.id)
        .order_by(ReportVersion.version.desc()).limit(1)
    )).scalar_one_or_none()
    version = (last.version + 1) if last else 1
    session.add(ReportVersion(
        finding_id=f.id, version=version, snapshot=snapshot, source=source, note=note[:500],
    ))
    return version


async def _resolve_edu_school_async(target_url: str | None) -> str | None:
    """详情接口用：域名目标也解析（放线程池 + 3s 超时），任何异常返回 None。"""
    if not target_url:
        return None
    try:
        from app.tools.edu_ip import lookup_school_async
        info = await lookup_school_async(target_url, timeout=3.0)
        return info["school"] if info else None
    except Exception:
        return None


@router.get("/tasks/{task_id}/findings")
async def list_findings(task_id: str, status: Optional[str] = None,
                        search: Optional[str] = Query(None, alias="q"),
                        compact: bool = Query(False),
                        limit: int = Query(0, ge=0, le=500),
                        offset: int = Query(0, ge=0),
                        session: AsyncSession = Depends(get_session)):
    """所有原始漏洞（可按 status 过滤）。compact/limit/offset 可选，默认全量全字段。"""
    q = (
        select(Finding, Review)
        .outerjoin(Review, Review.finding_id == Finding.id)
        .where(Finding.task_id == task_id)
    )
    if status:
        q = q.where(Finding.status == status)
    q = q.order_by(Finding.created_at.desc())
    return await _paginated_finding_list(session, q, search, compact, limit, offset)


@router.get("/tasks/{task_id}/results")
async def list_results(task_id: str, confidence: Optional[str] = None,
                       search: Optional[str] = Query(None, alias="q"),
                       compact: bool = Query(False),
                       limit: int = Query(0, ge=0, le=500),
                       offset: int = Query(0, ge=0),
                       session: AsyncSession = Depends(get_session)):
    """最终列表：仅 accepted 的漏洞，按信度分档（confirmed/likely/uncertain）。"""
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id, Review.verdict == "accepted")
    if confidence:
        q = q.where(Review.confidence == confidence)
    q = q.order_by(Review.score.desc())
    return await _paginated_finding_list(session, q, search, compact, limit, offset)


@router.get("/tasks/{task_id}/deepen-list")
async def deepen_list(task_id: str, search: Optional[str] = Query(None, alias="q"),
                      compact: bool = Query(False),
                      limit: int = Query(0, ge=0, le=500),
                      offset: int = Query(0, ge=0),
                      session: AsyncSession = Depends(get_session)):
    """打回深挖列表：审核判 deepen 的线索（含审核给的深挖指令）。
    供用户观察深挖管线——哪些线索被回炉、要证明什么。"""
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id, Review.verdict == "deepen"
    ).order_by(Review.reviewed_at.desc())

    def _post(f, r, d):
        d["deepen_directive"] = r.deepen_directive
        # superseded=已回炉重挖中；reviewed=深挖未生效已归档
        d["deepen_state"] = "reinvestigating" if f.status == "superseded" else "archived"

    return await _paginated_finding_list(session, q, search, compact, limit, offset, post=_post)


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str, session: AsyncSession = Depends(get_session)):
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == f.id))).scalar_one_or_none()
    d = _finding_dict(f, r)
    # 域名目标：详情接口异步补全归属（列表接口用零阻塞快路径，这里做完整 DNS 反查）
    if not d.get("edu_school"):
        d["edu_school"] = await _resolve_edu_school_async(f.target_url)
    d["score_breakdown"] = score_breakdown(f, r)
    try:
        from app.fusion import goal_gate
        d["fusion_goals"] = (await goal_gate.evaluate_task_goals(session, [f.task_id])).get(f.task_id)
    except Exception:
        d["fusion_goals"] = None
    return d


@router.get("/findings/{finding_id}/steps/{step_idx}/repeater")
async def finding_step_repeater(
    finding_id: str,
    step_idx: int,
    format: str = Query("png", pattern="^(png|html)$"),
    session: AsyncSession = Depends(get_session),
):
    """按步骤即时渲染 Burp Suite Repeater 浅色主题截图（PNG 或自包含 HTML）。"""
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == f.id))).scalar_one_or_none()
    from app.report_export import _eff, _finding_work_dir, normalize_steps
    from app.reporting.repeater_renderer import (
        enrich_steps_with_http_and_screenshots,
        render_repeater_html,
    )

    steps_raw = normalize_steps(_eff(f, r, "steps"))
    if step_idx < 1 or step_idx > max(1, len(steps_raw)):
        raise HTTPException(404, "复现步骤不存在")
    if not steps_raw:
        steps_raw = [{"desc": f.title, "poc": f.poc or "", "poc_http": f.poc_http or ""}]
    enriched = enrich_steps_with_http_and_screenshots(
        f,
        steps_raw,
        work_dir=_finding_work_dir(f),
        render_png=(format == "png"),
    )
    st = enriched[step_idx - 1]
    if format == "html":
        html_doc = render_repeater_html(
            st.get("raw_request") or "",
            st.get("raw_response") or "",
            title=st.get("desc") or "",
            target_url=f.target_url or "",
            status_code=int(st.get("http_status") or 0),
            step_index=step_idx,
        )
        return Response(html_doc, media_type="text/html; charset=utf-8")
    png_bytes = st.get("_repeater_png_bytes")
    if not png_bytes:
        raise HTTPException(503, "服务端未检测到可用的 chrome-headless-shell 二进制，请使用 ?format=html 预览")
    return Response(
        png_bytes,
        media_type="image/png",
        headers={"Content-Disposition": f'inline; filename="repeater-step-{step_idx}.png"'},
    )


@router.get("/findings/{finding_id}/report")
async def finding_report(finding_id: str, src_type: Optional[str] = Query(None),
                         session: AsyncSession = Depends(get_session)):
    """报告模板化：按 SRC 类型返回分节结构（章节导航 + 各节数据），前端据此渲染。"""
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == f.id))).scalar_one_or_none()
    if not src_type:
        task = await session.get(Task, f.task_id)
        src_type = (getattr(task, "src_type", None) or "edusrc") if task else "edusrc"
    f.edu_school = await _resolve_edu_school_async(f.target_url) or _edu_school_fast(f.target_url)
    return build_report_sections(f, r, src_type)


@router.get("/findings/{finding_id}/export")
async def export_report(finding_id: str, format: str = Query("md", pattern="^(md|json|docx|html)$"),
                        src_type: Optional[str] = Query(None),
                        download: bool = Query(True),
                        session: AsyncSession = Depends(get_session)):
    """报告导出增强：md / json(EduSRC) / docx / html(可打印 PDF)。

    download=0 时（前端「复制 Markdown」/ 抽屉预览）返回内联文本，不带 attachment 头。
    """
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == f.id))).scalar_one_or_none()
    if not src_type:
        task = await session.get(Task, f.task_id)
        src_type = (getattr(task, "src_type", None) or "edusrc") if task else "edusrc"
    f.edu_school = await _resolve_edu_school_async(f.target_url) or _edu_school_fast(f.target_url)
    base = f"riddle-report-{f.id[:8]}"
    disposition = 'attachment; filename="{}"' if download else 'inline; filename="{}"'
    if format == "md":
        return Response(
            build_report_markdown(f, r, src_type),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": disposition.format(f"{base}.md")},
        )
    if format == "json":
        from app.report_export import build_report_sections as _sections
        data = _sections(f, r, src_type)["data"]
        return Response(
            json.dumps(data, ensure_ascii=False, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": disposition.format(f"{base}.json")},
        )
    if format == "docx":
        return Response(
            build_docx_bytes(f, r, src_type),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": disposition.format(f"{base}.docx")},
        )
    return Response(
        build_report_html(f, r, src_type),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": disposition.format(f"{base}.html")},
    )


@router.get("/tasks/{task_id}/reports-export")
async def task_reports_export(task_id: str, format: str = Query("md", pattern="^(md|edusrc)$"),
                              submitted: Optional[bool] = None,
                              download: bool = Query(True),
                              session: AsyncSession = Depends(get_session)):
    """任务级批量报告导出（复审通过的全量，与单份导出同一套拼装实现）。

    format=md：全部报告以 --- 分隔拼成一份 Markdown；
    format=edusrc：EduSRC 平台提交 JSON 数组。
    download=0 返回内联文本（前端「复制全部」场景）。
    """
    task = await session.get(Task, task_id)
    src_type = (getattr(task, "src_type", None) or "edusrc") if task else "edusrc"
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id, Review.user_status == "passed"
    )
    if submitted is not None:
        q = q.where(Review.submitted == submitted)
    q = q.order_by(Review.submitted, Review.score.desc())
    rows = (await session.execute(q)).all()
    if not rows:
        raise HTTPException(404, "没有可导出的报告（复审通过列表为空）")

    base = f"riddle-reports-{task_id[:8]}"
    disposition = 'attachment; filename="{}"' if download else 'inline; filename="{}"'

    # 归属反查并发预解析：串行 await 时每条带 3s 超时 DNS，几十条报告会
    # 卡死事件循环分钟级。gather 并发解析后纯 CPU 拼装。
    async def _school(f):
        return await _resolve_edu_school_async(f.target_url) or _edu_school_fast(f.target_url)

    schools = await asyncio.gather(*[_school(f) for f, _ in rows])
    for (f, _), school in zip(rows, schools):
        f.edu_school = school

    if format == "edusrc":
        items = [build_edusrc_report_json(f, r, build_report_markdown(f, r, src_type))
                 for f, r in rows]
        payload = json.dumps(items, ensure_ascii=False, indent=2)
        media = "application/json; charset=utf-8"
        filename = f"{base}-edusrc.json"
    else:
        payload = "\n\n---\n\n".join(build_report_markdown(f, r, src_type) for f, r in rows)
        media = "text/markdown; charset=utf-8"
        filename = f"{base}.md"
    return Response(payload, media_type=media,
                    headers={"Content-Disposition": disposition.format(filename)})


@router.get("/tasks/{task_id}/review-queue")
async def user_review_queue(task_id: str, search: Optional[str] = Query(None, alias="q"),
                            compact: bool = Query(False),
                            limit: int = Query(0, ge=0, le=500),
                            offset: int = Query(0, ge=0),
                            session: AsyncSession = Depends(get_session)):
    """用户复审队列：AI accepted 且用户尚未处理（pending）的漏洞。"""
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id, Review.verdict == "accepted", Review.user_status == "pending"
    ).order_by(Review.score.desc())
    return await _paginated_finding_list(session, q, search, compact, limit, offset)


@router.get("/tasks/{task_id}/submit-list")
async def submit_list(task_id: str, submitted: Optional[bool] = None,
                      search: Optional[str] = Query(None, alias="q"),
                      compact: bool = False,
                      limit: int = Query(0, ge=0, le=500),
                      offset: int = Query(0, ge=0),
                      session: AsyncSession = Depends(get_session)):
    """待提交列表：用户复审通过(passed)的漏洞。submitted 过滤是否已提交。"""
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id, Review.user_status == "passed")
    if submitted is not None:
        q = q.where(Review.submitted == submitted)
    q = q.order_by(Review.submitted, Review.score.desc())
    if limit and not search:
        q = q.offset(offset).limit(limit + 1)
    rows = (await session.execute(q)).all()
    out = [_finding_dict(f, r, compact=compact) for f, r in rows]
    if search:
        out = [d for d in out if _matches_query(d, search)]
        if limit:
            out = out[offset:offset + limit + 1]
    if limit:
        return {
            "items": out[:limit],
            "has_more": len(out) > limit,
            "limit": limit,
            "offset": offset,
        }
    return out


@router.get("/tasks/{task_id}/rejected")
async def rejected_list(task_id: str, search: Optional[str] = Query(None, alias="q"),
                        compact: bool = Query(False),
                        limit: int = Query(0, ge=0, le=500),
                        offset: int = Query(0, ge=0),
                        session: AsyncSession = Depends(get_session)):
    """已驳回列表：用户复审判 rejected 的漏洞（可回看 / 恢复到复审队列）。"""
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id, Review.user_status == "rejected"
    ).order_by(Review.user_reviewed_at.desc().nullslast(), Review.score.desc())
    return await _paginated_finding_list(session, q, search, compact, limit, offset)


@router.get("/tasks/{task_id}/archived")
async def archived_list(task_id: str, search: Optional[str] = Query(None, alias="q"),
                        limit: int = Query(0, ge=0, le=200),
                        offset: int = Query(0, ge=0),
                        session: AsyncSession = Depends(get_session)):
    """AI 未采纳归档：AI 审核判 ignored（疑似误杀）或 deepen 深挖后未升级归档的漏洞。
    数据保留、默认不进主流程，供人工回看纠错——一键「恢复到复审队列」可救回被误判的好洞。

    支持分页（limit/offset）：量大时前端一次拉 50 条、滚动加载更多，避免一次全量拉取卡顿。
    搜索走服务端（q），保证跨全部页命中而不是只在已加载页里搜。"""
    q = select(Finding, Review).join(Review, Review.finding_id == Finding.id).where(
        Finding.task_id == task_id,
        Review.verdict.in_(["ignored", "deepen"]),
        Review.user_status == "pending",   # 用户已处理过的不再摆进来
        Finding.status != "superseded",    # 正在回炉重挖的 deepen 前身不显示（避免和新一轮重复）
    ).order_by(
        # 写/删类置顶（用户最容易在这里漏看真洞），其次 deepen，再是 ignored
        case((or_(
            Finding.title.ilike("%删除%"),
            Finding.title.ilike("%修改%"),
            Finding.title.ilike("%更新%"),
            Finding.title.ilike("%delete%"),
            Finding.title.ilike("%update%"),
            Finding.target_url.ilike("%delete%"),
            Finding.target_url.ilike("%update%"),
            Finding.target_url.ilike("%/save%"),
            Finding.target_url.ilike("%remove%"),
        ), 0), else_=1),
        case((Review.verdict == "deepen", 0), else_=1),
        Review.reviewed_at.desc().nullslast(), Review.score.desc(),
    )

    def _to_dict(f, r):
        d = _finding_dict(f, r)
        # 归档原因：ignored=AI 判非漏洞/误杀；deepen=AI 认可值得深挖、但深挖那轮没打穿（疑似好洞）
        if r.verdict == "ignored":
            d["archive_reason"] = "ignored"
            d["archive_reason_text"] = "AI 判为非漏洞（可能误杀）"
        else:
            d["archive_reason"] = "deepen"
            d["archive_reason_text"] = "深挖未果 · 疑似好洞"
        d["is_write_op"] = looks_like_write_op(
            f.title or "", f.target_url or "", f.vuln_type or "", f.description or "",
        )
        if d["is_write_op"]:
            d["archive_reason_text"] = (
                "写/删 · 深挖未果" if r.verdict == "deepen" else "写/删 · AI 未收"
            )
        d["ignore_reasons"] = r.ignore_reasons or []
        d["deepen_directive"] = r.deepen_directive or ""
        return d

    # 有搜索时：DB 层无法覆盖全文匹配（跨报告正文/理由等 JSON 字段），仍需取全量再过滤，
    # 但过滤后仍按 limit/offset 切片，保持分页协议一致。
    if search and search.strip():
        rows = (await session.execute(q)).all()
        matched = [d for d in (_to_dict(f, r) for f, r in rows) if _matches_query(d, search)]
        if not limit:
            return matched
        page = matched[offset:offset + limit]
        return {"items": page, "has_more": offset + limit < len(matched),
                "limit": limit, "offset": offset}

    if not limit:
        rows = (await session.execute(q)).all()
        return [_to_dict(f, r) for f, r in rows]

    # DB 层分页：多取 1 条判断是否还有下一页
    rows = (await session.execute(q.offset(offset).limit(limit + 1))).all()
    has_more = len(rows) > limit
    page = [_to_dict(f, r) for f, r in rows[:limit]]
    return {"items": page, "has_more": has_more, "limit": limit, "offset": offset}


@router.post("/results/{finding_id}/restore")
async def restore_archived(finding_id: str, session: AsyncSession = Depends(get_session)):
    """把 AI 未采纳（ignored/deepen）的归档漏洞救回复审队列：
    verdict 改 accepted、user_status 置 pending，人工重新裁决。用于纠正 AI 误判。"""
    r = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    if not r:
        raise HTTPException(404, "审核记录不存在")
    if r.verdict not in ("ignored", "deepen"):
        raise HTTPException(400, "该漏洞不在 AI 未采纳归档中，无需恢复")
    r.verdict = "accepted"
    r.user_status = "pending"
    prev_note = (r.reviewer_notes or "").rstrip()
    r.reviewer_notes = (prev_note + "\n[人工恢复] 由 AI 未采纳归档手动救回复审队列。").strip()
    f = await session.get(Finding, finding_id)
    if f and f.status != "superseded":
        f.status = "reviewed"
    await session.commit()
    return {"ok": True, "id": finding_id}


@router.get("/tasks/{task_id}/killsweeps")
async def killsweep_list(task_id: str, only_hits: bool = False,
                         include_invalid: bool = False,
                         search: Optional[str] = Query(None, alias="q"),
                         session: AsyncSession = Depends(get_session)):
    """通杀列：人工复审通过后，无论是否命中同款站、是否分析失败，都会进入此列。

    only_hits=true 时只返回判定可通杀的命中项（旧行为）。
    默认隐藏人工标记无效的记录。
    """
    q = (
        select(Killsweep, Finding.title)
        .outerjoin(Finding, Finding.id == Killsweep.origin_finding_id)
        .where(Killsweep.task_id == task_id)
    )
    if only_hits:
        q = q.where(Killsweep.is_killsweep == True)  # noqa: E712
    if not include_invalid:
        q = q.where(Killsweep.status != "invalid")
    q = q.order_by(
        case(
            (Killsweep.status == "analyzing", 0),
            (Killsweep.status == "failed", 1),
            (Killsweep.status == "cancelled", 2),
            else_=3,
        ),
        Killsweep.is_killsweep.desc(),
        Killsweep.verified.desc(),
        Killsweep.created_at.desc(),
    )
    rows = (await session.execute(q)).all()
    out = []
    for k, origin_title in rows:
        item = {
            "id": k.id,
            "task_id": k.task_id,
            "origin_finding_id": k.origin_finding_id,
            "origin_title": origin_title or "",
            "product_name": k.product_name,
            "vuln_type": k.vuln_type,
            "vuln_summary": k.vuln_summary,
            "fofa_query": k.fofa_query,
            "fingerprint": k.fingerprint,
            "asset_count": k.asset_count,
            "edu_count": k.edu_count,
            "is_killsweep": k.is_killsweep,
            "has_sites": bool(k.is_killsweep and ((k.affected_table or []) or k.verified_url)),
            "confidence": k.confidence,
            "verified_url": k.verified_url,
            "verified": k.verified,
            "affected_table": k.affected_table or [],
            "notes": k.notes,
            "status": k.status,
            "retryable": killsweep_retryable(k.status, bool(k.is_killsweep)),
            "derived_findings": k.derived_findings or [],
            "derived_count": len(k.derived_findings or []),
            "progress": k.progress or {},
            "fail_reason": k.fail_reason or "",
            "created_at": to_cst_iso(k.created_at),
            "updated_at": to_cst_iso(k.updated_at),
        }
        if _matches_query(item, search):
            out.append(item)
    return out


class UserReviewRequest(BaseModel):
    user_status: Optional[str] = None       # passed / rejected / pending
    user_severity: Optional[str] = None      # 严重/高危/中危/低危
    user_notes: Optional[str] = None
    user_edits: Optional[dict] = None        # {title, description, steps, poc, affected_scope, ...}
    submitted: Optional[bool] = None


class KillsweepInvalidRequest(BaseModel):
    reason: str = "人工标记无效"


@router.post("/tasks/{task_id}/killsweeps/{killsweep_id}/invalidate")
async def invalidate_killsweep(task_id: str, killsweep_id: str,
                               req: KillsweepInvalidRequest | None = None,
                               session: AsyncSession = Depends(get_session)):
    """人工把通杀候选标记为无效。

    默认通杀列表隐藏 status=invalid 的记录；原始记录保留在 DB 里，便于后续审计或人工回捞。
    """
    k = await session.get(Killsweep, killsweep_id)
    if not k or k.task_id != task_id:
        raise HTTPException(404, "通杀记录不存在")
    if k.status == "invalid":
        return {"ok": True, "id": k.id, "status": k.status or "invalid", "already_invalid": True}
    reason = ((req.reason if req else "") or "人工标记无效").strip()[:500]
    now = _now()
    k.is_killsweep = False
    k.status = "invalid"
    k.updated_at = now
    marker = f"[人工标记无效] {reason}"
    k.notes = f"{(k.notes or '').strip()}\n{marker}".strip()
    session.add(TaskEvent(
        task_id=task_id,
        agent="killsweep",
        kind="killsweep_invalid",
        level="warn",
        message=f"通杀记录已标记无效：{k.product_name or k.vuln_summary or k.id}",
        payload={"killsweep_id": k.id, "product": k.product_name, "reason": reason},
    ))
    await session.commit()
    await bus.publish(task_id, {
        "agent": "killsweep",
        "kind": "killsweep_invalid",
        "level": "warn",
        "killsweep_id": k.id,
        "product": k.product_name,
        "reason": reason,
        "ts": datetime.now(timezone.utc).isoformat(),
    })
    return {"ok": True, "id": k.id, "status": k.status}


@router.post("/tasks/{task_id}/killsweeps/{killsweep_id}/retry")
async def retry_killsweep(task_id: str, killsweep_id: str,
                          session: AsyncSession = Depends(get_session)):
    """重启通杀 Hunter：LLM/中转站抖动失败后，不必把复审改回 pending。"""
    k = await session.get(Killsweep, killsweep_id)
    if not k or k.task_id != task_id:
        raise HTTPException(404, "通杀记录不存在")
    if not killsweep_retryable(k.status, bool(k.is_killsweep)):
        if k.status == "invalid":
            raise HTTPException(400, "已标记无效的通杀记录不能重启")
        raise HTTPException(400, "已有通杀命中，无需重启")
    finding_id = (k.origin_finding_id or "").strip()
    if not finding_id:
        raise HTTPException(400, "缺少源漏洞，无法重启")
    f = await session.get(Finding, finding_id)
    if not f or f.task_id != task_id:
        raise HTTPException(404, "源漏洞不存在")
    from app.orchestrator import manager
    runner = manager._runners.get(task_id)
    if runner and finding_id in runner._killsweep_inflight:
        raise HTTPException(409, "通杀正在运行，请稍后再试")
    started = await manager.trigger_killsweep(task_id, finding_id)
    if not started:
        raise HTTPException(409, "通杀正在运行，请稍后再试")
    session.add(TaskEvent(
        task_id=task_id,
        agent="killsweep",
        kind="killsweep_retry",
        level="info",
        message=f"手动重启通杀分析：{k.product_name or k.vuln_summary or finding_id}",
        payload={"killsweep_id": k.id, "finding_id": finding_id},
    ))
    await session.commit()
    return {"ok": True, "id": k.id, "finding_id": finding_id, "status": "analyzing"}


class KillsweepEnqueueRequest(BaseModel):
    count: int = 1  # 人工选择通杀资产数量


@router.post("/tasks/{task_id}/killsweeps/{killsweep_id}/enqueue")
async def enqueue_killsweep_assets(task_id: str, killsweep_id: str,
                                   req: KillsweepEnqueueRequest,
                                   session: AsyncSession = Depends(get_session)):
    """人工选择通杀资产数量：从 affected_table 的 verified 站点按序入队 count 个打洞。

    通杀闭环：分析完成后只自动入队 1 个最低单位证明通杀；这里由人工决定批量打多少个。
    """
    from app.orchestrator import manager
    runner = manager._runners.get(task_id)
    if not runner:
        raise HTTPException(409, "任务未在运行，无法入队通杀资产")
    try:
        result = await runner.enqueue_killsweep_assets(session, task_id, killsweep_id, req.count)
    except ValueError as e:
        raise HTTPException(400, str(e))
    session.add(TaskEvent(
        task_id=task_id,
        agent="killsweep",
        kind="killsweep_enqueue",
        level="info",
        message=f"人工选择通杀 {result['enqueued']} 个资产入队打洞",
        payload={"killsweep_id": killsweep_id, **result},
    ))
    await session.commit()
    return {"ok": True, "id": killsweep_id, **result}


class KillsweepBatchRequest(BaseModel):
    ids: list[str] = []
    reason: str = "人工批量标记无效"


@router.post("/tasks/{task_id}/killsweeps/batch-invalidate")
async def batch_invalidate_killsweeps(task_id: str, req: KillsweepBatchRequest,
                                      session: AsyncSession = Depends(get_session)):
    """批量把通杀候选标记为无效（默认从通杀列隐藏，原始记录保留审计）。"""
    ids = [i for i in (req.ids or []) if i][:200]
    if not ids:
        raise HTTPException(400, "未指定通杀记录")
    now = _now()
    done = 0
    for k in (await session.execute(
            select(Killsweep).where(Killsweep.task_id == task_id, Killsweep.id.in_(ids))
    )).scalars().all():
        if k.status == "invalid":
            continue
        k.is_killsweep = False
        k.status = "invalid"
        k.updated_at = now
        marker = f"[人工批量标记无效] {(req.reason or '').strip()[:200]}"
        k.notes = f"{(k.notes or '').strip()}\n{marker}".strip()
        done += 1
    if done:
        session.add(TaskEvent(
            task_id=task_id,
            agent="killsweep",
            kind="killsweep_batch_invalid",
            level="warn",
            message=f"批量标记 {done} 条通杀记录为无效",
            payload={"count": done, "reason": (req.reason or "")[:200]},
        ))
    await session.commit()
    return {"ok": True, "count": done}


@router.post("/tasks/{task_id}/killsweeps/batch-retry")
async def batch_retry_killsweeps(task_id: str, req: KillsweepBatchRequest,
                                 session: AsyncSession = Depends(get_session)):
    """批量重启通杀分析（仅可重启状态）。"""
    ids = [i for i in (req.ids or []) if i][:200]
    if not ids:
        raise HTTPException(400, "未指定通杀记录")
    from app.orchestrator import manager
    runner = manager._runners.get(task_id)
    if not runner:
        raise HTTPException(409, "任务未在运行，无法重启通杀")
    started = 0
    skipped = 0
    for k in (await session.execute(
            select(Killsweep).where(Killsweep.task_id == task_id, Killsweep.id.in_(ids))
    )).scalars().all():
        if not killsweep_retryable(k.status, bool(k.is_killsweep)):
            skipped += 1
            continue
        finding_id = (k.origin_finding_id or "").strip()
        if not finding_id:
            skipped += 1
            continue
        if await manager.trigger_killsweep(task_id, finding_id):
            started += 1
        else:
            skipped += 1
    if started:
        session.add(TaskEvent(
            task_id=task_id,
            agent="killsweep",
            kind="killsweep_batch_retry",
            level="info",
            message=f"批量重启 {started} 条通杀分析",
            payload={"count": started},
        ))
    await session.commit()
    return {"ok": True, "started": started, "skipped": skipped}


@router.get("/tasks/{task_id}/killsweeps/stats")
async def killsweep_stats(task_id: str, session: AsyncSession = Depends(get_session)):
    """通杀列作战统计：总数/命中/出洞/成功率/教育覆盖。"""
    rows = (await session.execute(
        select(Killsweep).where(Killsweep.task_id == task_id, Killsweep.status != "invalid")
    )).scalars().all()
    total = len(rows)
    analyzing = sum(1 for k in rows if k.status == "analyzing")
    failed = sum(1 for k in rows if k.status == "failed")
    hits = sum(1 for k in rows if k.is_killsweep)
    verified = sum(1 for k in rows if k.verified)
    derived = sum(len(k.derived_findings or []) for k in rows)
    edu_covered = len({it.get("school") for k in rows for it in (k.affected_table or [])
                       if isinstance(it, dict) and it.get("school")})
    return {
        "total": total,
        "analyzing": analyzing,
        "failed": failed,
        "hits": hits,
        "verified": verified,
        "derived": derived,
        "edu_covered": edu_covered,
        "hit_rate": round(hits / total, 3) if total else 0,
        "success_rate": round(verified / total, 3) if total else 0,
    }


@router.get("/tasks/{task_id}/killsweeps/export")
async def killsweep_export(task_id: str, format: str = Query("md", pattern="^(md|json|csv)$"),
                           session: AsyncSession = Depends(get_session)):
    """通杀列导出：md 报告 / json 原始 / csv 资产明细。"""
    rows = (await session.execute(
        select(Killsweep, Finding.title)
        .outerjoin(Finding, Finding.id == Killsweep.origin_finding_id)
        .where(Killsweep.task_id == task_id, Killsweep.status != "invalid")
        .order_by(Killsweep.created_at.desc())
    )).all()
    items = []
    for k, origin_title in rows:
        items.append({
            "id": k.id,
            "product_name": k.product_name,
            "origin_title": origin_title or "",
            "vuln_type": k.vuln_type,
            "vuln_summary": k.vuln_summary,
            "fofa_query": k.fofa_query,
            "fingerprint": k.fingerprint,
            "asset_count": k.asset_count,
            "edu_count": k.edu_count,
            "is_killsweep": k.is_killsweep,
            "confidence": k.confidence,
            "verified": k.verified,
            "verified_url": k.verified_url,
            "affected_table": k.affected_table or [],
            "derived_count": len(k.derived_findings or []),
            "status": k.status,
            "fail_reason": k.fail_reason or "",
            "notes": k.notes,
            "created_at": to_cst_iso(k.created_at),
        })
    if format == "json":
        return Response(json.dumps(items, ensure_ascii=False, indent=2),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="killsweeps.json"'})
    if format == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["产品", "源漏洞", "类型", "可通杀", "置信度", "已验证", "全网", "教育", "出洞数",
                    "状态", "失败原因", "FOFA语法", "指纹", "验证URL", "发现时间"])
        for it in items:
            w.writerow([it["product_name"], it["origin_title"], it["vuln_type"],
                        "是" if it["is_killsweep"] else "否", it["confidence"],
                        "是" if it["verified"] else "否", it["asset_count"], it["edu_count"],
                        it["derived_count"], it["status"], it["fail_reason"],
                        it["fofa_query"], it["fingerprint"], it["verified_url"], it["created_at"]])
        return Response("\ufeff" + buf.getvalue(),
                        media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="killsweeps.csv"'})
    lines = [f"# 通杀列导出（{len(items)} 条）", ""]
    for it in items:
        lines.append(f"## {it['product_name'] or it['origin_title'] or it['id']}")
        lines.append(f"- 源漏洞：{it['origin_title']}")
        lines.append(f"- 类型：{it['vuln_type']}　可通杀：{'是' if it['is_killsweep'] else '否'}　置信度：{it['confidence']}")
        lines.append(f"- 全网 {it['asset_count']} / 教育 {it['edu_count']}　已验证：{'是' if it['verified'] else '否'}　出洞：{it['derived_count']}")
        lines.append(f"- 状态：{it['status']}　失败原因：{it['fail_reason'] or '-'}")
        if it["fofa_query"]:
            lines.append(f"- FOFA：`{it['fofa_query']}`")
        if it["fingerprint"]:
            lines.append(f"- 指纹：{it['fingerprint']}")
        if it["verified_url"]:
            lines.append(f"- 验证URL：{it['verified_url']}")
        for row in it["affected_table"]:
            lines.append(f"  - [{row.get('status')}] {row.get('school') or '待确认'} {row.get('url') or row.get('host') or '-'} — {row.get('evidence') or ''}")
        lines.append("")
    return Response("\n".join(lines), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="killsweeps.md"'})


class ReportAssistantRequest(BaseModel):
    message: str
    history: list[dict] = []  # 兼容旧前端；优先使用 DB 持久化历史


REPORT_ASSISTANT_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "对该漏洞相关目标发一个 HTTP 请求，用于补充验证或查看响应。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "default": "GET"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string"},
                    "json_body": {"type": "object"},
                    "follow_redirects": {"type": "boolean", "default": False},
                    "confirm_destructive": {"type": "boolean", "default": False},
                    "confirm_reason": {"type": "string"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "执行简短验证命令（如 curl）。用于用户明确要求再操作/验证时。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "integer", "default": 30},
                    "confirm_destructive": {"type": "boolean", "default": False},
                    "confirm_reason": {"type": "string"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_report_edits",
            "description": (
                "提出对当前报告字段的改稿，不会直接写入数据库。润色标题/描述/复现/PoC/影响范围/建议等级时必须调用。"
                "前端可一键应用到编辑器。只填需要改的字段。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "affected_scope": {"type": "string"},
                    "steps": {
                        "type": "array",
                        "items": {
                            "oneOf": [
                                {"type": "string"},
                                {"type": "object", "properties": {
                                    "desc": {"type": "string", "description": "这一步的操作说明"},
                                    "poc": {"type": "string", "description": "这一步对应的 curl 验证命令"},
                                    "poc_http": {"type": "string", "description": "这一步对应的原始 HTTP 请求包（请求行+Host+头+空行+请求体），可直接粘贴到 yakit / Burp 手动复现"},
                                }, "required": ["desc"]},
                            ]
                        },
                        "description": "复现步骤：每步可写字符串或 {desc, poc, poc_http} 对象（每步带对应 curl 命令与原始请求包）",
                    },
                    "poc": {"type": "string"},
                    "poc_http": {"type": "string", "description": "全局原始 HTTP 请求包（yakit / Burp 手动请求包），与 poc(curl) 对应"},
                    "severity": {"type": "string", "enum": ["严重", "高危", "中危", "低危"]},
                    "rationale": {"type": "string", "description": "改了什么、为什么这样改（给审核员看的短说明）"},
                },
            },
        },
    },
]


def _llm_for_task(task: Task) -> LLMClient:
    return llm_client_for_task(task)


def _assistant_context(f: Finding, r: Review | None, task: Task | None = None) -> str:
    rv = r
    edits = (rv.user_edits if rv else None) or {}
    src_type = (getattr(task, "src_type", None) or "edusrc").strip() or "edusrc"
    src_rules = (getattr(task, "src_rules", None) or "").strip()
    title = edits.get("title") or f.title
    description = edits.get("description") if edits.get("description") not in (None, "") else f.description
    affected = edits.get("affected_scope") if edits.get("affected_scope") not in (None, "") else f.affected_scope
    steps = edits.get("steps") if edits.get("steps") not in (None, "") else f.steps
    poc = edits.get("poc") if edits.get("poc") not in (None, "") else f.poc
    poc_http = edits.get("poc_http") if edits.get("poc_http") not in (None, "") else f.poc_http
    return f"""# 当前漏洞报告完整上下文（你只围绕这一份报告工作）
- SRC 类型：{src_type}
- 任务附加规则：{_clip_text(src_rules or '（无）', 400)}
- 标题：{title}
- 类型：{f.vuln_type}
- 目标 URL：{f.target_url}
- 归属单位：{f.owner}
- Worker 自评等级：{f.severity_claimed}
- 审核结论：verdict={rv.verdict if rv else '-'} / 最终等级={rv.severity_final if rv else '-'} / 人工等级={rv.user_severity if rv else '-'} / 信度={rv.confidence if rv else '-'} / score={rv.score if rv else '-'}
- 是否复现：{rv.reproduced if rv else '-'} / 是否重复：{rv.is_duplicate if rv else '-'} / 是否在范围：{rv.in_scope if rv else '-'}

## 漏洞描述
{_clip_text(description or '（无）', 1200)}

## 影响范围
{_clip_text(affected or '（无）', 800)}

## 复现步骤
{_clip_json(steps or [], 1200)}

## PoC
{_clip_text(poc or '（无）', 1200)}

## 原始请求包（yakit / Burp 手动请求包）
{_clip_text(poc_http or '（无）', 2000)}

## 原始请求（取证包）
{_clip_text(f.raw_request or '（无）', 1600)}

## 原始响应（取证包）
{_clip_text(f.raw_response or '（无）', 2200)}

## 证据
{_clip_json(f.evidence or {}, 1200)}

## 攻击链路
{_clip_json(f.kill_chain or [], 1200)}

## Worker 自检
{_clip_json(f.self_check or {}, 800) if getattr(f, 'self_check', None) else '（无）'}

## AI 审核备注
{_clip_text((rv.reviewer_notes if rv else '') or '（无）', 900)}

## 人工复审备注
{_clip_text((rv.user_notes if rv else '') or '（无）', 900)}
"""


_ASSISTANT_SYSTEM_PROMPT = (
    "你是知蠹 Riddle 的漏洞报告助手，只服务当前这一份 finding。你同时是资深 SRC 审核员和报告编辑。\n"
    "工作方式：\n"
    "1. 先读上下文里的请求/响应/PoC/证据/攻击链。能回答就直接答，不要一上来调工具。\n"
    "2. 结论先行：过审判断（能交 / 补证据再交 / 像误报）+ 一句理由，再写证据缺口和改稿建议。\n"
    "3. 口径跟任务 SRC 类型走：edusrc 写清学校/系统/接口与可验证危害；enterprise 写清业务影响与利用门槛。\n"
    "4. 用户要润色、改稿、重写标题/描述/复现/PoC 时，必须调用 propose_report_edits 给出可落地字段；"
    "正文用中文说明改了什么。不要只口头说「建议改成…」却不调工具。"
    "复现步骤(steps) 逐条给对象 {desc, poc, poc_http}——desc 写做什么+预期结果，poc 写该步的 curl 命令，"
    "poc_http 写同一请求的原始 HTTP 请求包（请求行+Host+头+空行+请求体，可直接粘贴到 yakit / Burp 请求编辑器手动复现）。"
    "操作类步骤（访问、登录、构造请求、取证）每步都要同时给出 curl 和请求包，不要留空；只有纯观察/判断性步骤才允许省略。"
    "全局 poc 放一键串起的完整 curl 复现链，全局 poc_http 放对应的完整原始请求包。\n"
    "5. 仅当用户明确要求复测、看还在不在、或现有证据对不上时，才用 http_request/run_shell 做少量定向验证。"
    "禁止扫描、爆破、改密、改数据、破坏现场。\n"
    "6. 工具结果必须解读：状态码、关键响应片段、对结论的影响。禁止只说「已完成」。\n"
    "7. 等级要校准：未授权读敏感数据/RCE/GetShell 才配严重；普通信息泄露不要抬到高危。\n"
    "8. 用简洁中文 Markdown。最后用「下一步」列 1–3 条用户可以接着问的动作。"
)


from urllib.parse import urlparse

_ASSISTANT_MAX_ROUNDS = int(os.environ.get("REPORT_ASSISTANT_MAX_ROUNDS", "10"))
_MD_URL_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_URL_RE = re.compile(r"https?://[^\s<>()'\"]+")


def _assistant_target_host(f: "Finding") -> str:
    """报告助手出网边界的目标 host（finding 所属目标）。"""
    try:
        return (urlparse(f.target_url or "").hostname or "").strip().lower()
    except Exception:
        return ""


def _assistant_url_allowed(url: str, target_host: str) -> bool:
    """助手 http_request/run_shell 的目标域白名单：仅放行目标 host 及其子域。

    finding 的 poc/raw_response 是目标站可控文本，进入助手上下文后可能注入指令
    （把助手当内网跳板）。与 browser_action 的 _url_allowed 同一套判定口径。
    局限：run_shell 里的 URL 靠静态提取，经变量间接/二次解释的不在检查范围。
    """
    if not target_host:
        return True  # finding 无目标 host（如手工构造/遗留数据）时不限制
    try:
        u = urlparse(url)
    except Exception:
        return False
    if (u.scheme or "").lower() not in ("http", "https"):
        return False
    host = (u.hostname or "").strip().lower()
    return bool(host) and (host == target_host or host.endswith("." + target_host))


def _clean_assistant_url(value: str) -> str:
    text = str(value or "").strip().strip("`'\"<>")
    md = _MD_URL_RE.search(text)
    if md:
        return md.group(2).strip()
    url = _URL_RE.search(text)
    return (url.group(0) if url else text).strip()


def _clean_shell_command(command: str) -> str:
    text = str(command or "").replace("\r\n", "\n").replace("\r", "\n")
    text = _MD_URL_RE.sub(lambda m: m.group(2), text)
    # LLM 有时把多行 shell 的续行符压成 "\ -H"，这会让 curl 参数错位。
    text = re.sub(r"\\[ \t]+(?=-{1,2}[A-Za-z])", " ", text)
    return text.strip()


def _safe_timeout(value, *, default: int = 30, upper: int = 60) -> int:
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, str):
        raw = value.strip().lower()
        if raw in {"", "false", "none", "null", "default", "auto"}:
            return default
        try:
            parsed = int(float(raw))
        except Exception:
            return default
    else:
        try:
            parsed = int(value)
        except Exception:
            return default
    return max(1, min(parsed, upper))


def _looks_like_unexecuted_tool_text(text: str) -> bool:
    low = (text or "").lower()
    if any(marker in low for marker in ("<｜｜dsml", "tool_calls", "invoke name=", "run_shell", "http_request")):
        return True
    return bool(re.search(r"(^|\n)\s*(#.*\n)?\s*curl\s+-", text or "", re.I))


def _tool_call_summary(name: str, args: dict) -> str:
    """把一次工具调用浓缩成一句人话，给前端实时展示『助手正在干什么』。"""
    if name == "http_request":
        method = (args.get("method") or "GET").upper()
        return f"{method} {args.get('url', '')}".strip()
    if name == "run_shell":
        return (args.get("command") or "").strip()[:200]
    if name == "propose_report_edits":
        keys = [k for k in ("title", "description", "affected_scope", "steps", "poc", "poc_http", "severity") if args.get(k)]
        return "改稿：" + ("、".join(keys) if keys else "字段草案")
    return name


def _tool_result_summary(name: str, result: dict) -> str:
    """把工具结果浓缩成一句关键信息，给前端实时展示。"""
    if not isinstance(result, dict):
        return str(result)[:200]
    if result.get("needs_confirm"):
        return f"需反思确认：{result.get('error', '')}"[:200]
    if result.get("blocked"):
        return f"已拦截：{result.get('error', '')}"[:200]
    if result.get("ok") is False:
        return f"失败：{result.get('error', '')}"[:200]
    if name == "http_request":
        status = result.get("status_code") or "?"
        blen = result.get("body_len")
        if blen is None:
            blen = len(result.get("body") or "")
        return f"HTTP {status} · 响应 {blen} 字节"
    if name == "run_shell":
        out = result.get("output") or ""
        rc = result.get("return_code")
        extra = " · 超时" if result.get("timed_out") else ""
        return f"退出码 {rc if rc is not None else '?'} · 输出 {len(out)} 字节{extra}"
    if name == "propose_report_edits":
        if result.get("ok") is False:
            return f"改稿未采纳：{result.get('error', '')}"[:200]
        keys = list((result.get("edits") or {}).keys())
        return "可一键应用：" + ("、".join(k for k in keys if k != "rationale") or "草案")
    return "完成"


def _normalize_proposed_edits(args: dict) -> dict:
    """校验助手提出的改稿；空草案视为失败，避免前端出现空的一键应用。"""
    if not isinstance(args, dict):
        return {"ok": False, "error": "改稿参数无效"}
    edits: dict = {}
    title = str(args.get("title") or "").strip()
    if title:
        edits["title"] = title[:200]
    description = str(args.get("description") or "").strip()
    if description:
        edits["description"] = description[:8000]
    affected = str(args.get("affected_scope") or "").strip()
    if affected:
        edits["affected_scope"] = affected[:4000]
    poc = str(args.get("poc") or "").strip()
    if poc:
        edits["poc"] = poc[:8000]
    poc_http = str(args.get("poc_http") or "").strip()
    if poc_http:
        edits["poc_http"] = poc_http[:12000]
    raw_steps = args.get("steps")
    if isinstance(raw_steps, str):
        raw_steps = [line.strip() for line in raw_steps.splitlines()]
    if isinstance(raw_steps, list):
        steps: list = []
        for s in raw_steps[:40]:
            if isinstance(s, dict):
                desc = str(s.get("desc") or s.get("text") or "").strip()
                poc = str(s.get("poc") or "").strip()
                poc_http = str(s.get("poc_http") or s.get("http") or "").strip()
                if desc:
                    steps.append({"desc": desc, "poc": poc, "poc_http": poc_http})
            elif str(s).strip():
                steps.append(str(s).strip())
        if steps:
            edits["steps"] = steps
    severity = str(args.get("severity") or "").strip()
    if severity in _ASSISTANT_SEVERITIES:
        edits["severity"] = severity
    rationale = str(args.get("rationale") or "").strip()
    if rationale:
        edits["rationale"] = rationale[:500]
    payload = {k: v for k, v in edits.items() if k != "rationale"}
    if not payload:
        return {"ok": False, "error": "没有可应用的改稿字段"}
    return {"ok": True, "edits": edits}


def _build_assistant_messages(
    f: Finding,
    r: Review | None,
    req: ReportAssistantRequest,
    task: Task | None = None,
) -> list[dict]:
    messages: list[dict] = [
        {"role": "system", "content": _ASSISTANT_SYSTEM_PROMPT},
        {"role": "user", "content": _ASSISTANT_STATIC_PREFIX},
        {"role": "user", "content": _assistant_context(f, r, task)},
    ]
    for h in (req.history or [])[-_ASSISTANT_HISTORY_TURNS:]:
        role = h.get("role")
        content = _clip_text(h.get("content") or "", _ASSISTANT_HISTORY_CHARS)
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": req.message})
    return messages


def _assistant_unavailable_message(exc: BaseException) -> str:
    """把 LLM/端点池失败收敛成前端可读短文案（流式与非流式共用）。"""
    if isinstance(exc, LLMError):
        return f"报告助手暂不可用：{exc}"
    if isinstance(exc, RuntimeError):
        return f"报告助手暂不可用：{exc}"
    return "报告助手暂不可用：内部执行异常，已保护底层错误细节。"


def _run_report_assistant(
    f: Finding,
    r: Review | None,
    task: Task,
    req: ReportAssistantRequest,
    cancel_event: threading.Event,
    emit=None,
) -> dict:
    """运行报告助手；emit(event:dict) 可选回调，每完成一步就推一条事件用于流式展示。

    使用与 Worker 相同的 llm_client_for_task：任务/全局端点池、failover、冷却均生效。
    LLMError（含池内全部端点失败）在此收敛为 answer，避免 SSE 路径把异常吞成「已完成」。
    """
    tool_logs: list[dict] = []
    executor: ToolExecutor | None = None

    def _emit(ev: dict) -> None:
        if emit:
            try:
                emit(ev)
            except Exception:
                pass

    try:
        llm = _llm_for_task(task)
        executor = ToolExecutor(f"report_assistant_{f.target_url or f.id}", cancel_event=cancel_event)
        messages = _build_assistant_messages(f, r, req, task)
        return _run_report_assistant_loop(
            llm, executor, messages, tool_logs, cancel_event, _emit,
            target_host=_assistant_target_host(f),
        )
    except (LLMError, RuntimeError) as e:
        msg = _assistant_unavailable_message(e)
        _emit({"type": "final", "text": msg})
        return {"answer": msg, "tool_logs": tool_logs}
    finally:
        if executor is not None:
            executor.kill_processes()


def _run_report_assistant_loop(
    llm: LLMClient,
    executor: ToolExecutor,
    messages: list[dict],
    tool_logs: list[dict],
    cancel_event: threading.Event,
    emit,
    target_host: str = "",
) -> dict:
    """target_host：出网边界（http_request/run_shell 仅允许该 host 及其子域）。

    空 = 不限制（兼容旧调用方/无目标 finding）。"""

    suggested_edits: dict | None = None
    for round_idx in range(_ASSISTANT_MAX_ROUNDS):
        if cancel_event.is_set():
            return {"answer": "已停止。", "tool_logs": tool_logs, "suggested_edits": suggested_edits}

        # 最后一轮强制收口：不再给工具，逼模型基于已有信息给出文字结论，避免「执行完就沉默」。
        last_round = round_idx == _ASSISTANT_MAX_ROUNDS - 1
        call_messages = messages
        if last_round:
            emit({"type": "thinking", "text": "正在汇总结论…"})
            call_messages = messages + [{
                "role": "user",
                "content": (
                    "这是最后收口轮。不要再提出新的 curl/工具调用，也不要用文字伪造 tool_calls。"
                    "只能基于已执行结果给出结论；如证据还不够，明确说明还差什么。"
                ),
            }]
            msg = llm.chat(call_messages, tools=REPORT_ASSISTANT_TOOLS, tool_choice="none", temperature=0.2)
        else:
            emit({"type": "thinking", "text": "正在分析…"})
            msg = llm.chat(call_messages, tools=REPORT_ASSISTANT_TOOLS, tool_choice="auto", temperature=0.2)

        tool_calls = getattr(msg, "tool_calls", None)
        # 模型在调工具前给的思考文字，也实时透出来。
        if msg.content and msg.content.strip():
            emit({"type": "assistant_partial", "text": msg.content.strip()})

        assistant_msg = {"role": "assistant", "content": msg.content or ""}
        if tool_calls and not last_round:
            assistant_msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
                for tc in tool_calls
            ]
        messages.append(assistant_msg)

        if not tool_calls or last_round:
            answer = (msg.content or "").strip()
            if _looks_like_unexecuted_tool_text(answer):
                if not last_round:
                    messages.append({
                        "role": "user",
                        "content": (
                            "你刚才用文字写了一个待执行的命令/工具调用，但后端没有真正执行它。"
                            "如果还需要验证，请下一轮使用 function calling 调用 http_request 或 run_shell；"
                            "如果不需要，就直接给出结论。"
                        ),
                    })
                    continue
                answer = (
                    "助手达到本次辅助验证轮数上限，最后一轮仍提出了新的未执行验证动作。"
                    "我没有把这段伪工具调用当作结论；请基于上方已执行的工具结果判断，"
                    "或再次发起助手请求继续验证。"
                )
            if not answer:
                answer = _fallback_answer(tool_logs)
            emit({"type": "final", "text": answer, "suggested_edits": suggested_edits})
            return {"answer": answer, "tool_logs": tool_logs, "suggested_edits": suggested_edits}

        for tc in tool_calls:
            if cancel_event.is_set():
                return {"answer": "已停止。", "tool_logs": tool_logs, "suggested_edits": suggested_edits}
            try:
                args = json.loads(tc.function.arguments or "{}")
            except Exception:
                args = {}
            emit({
                "type": "tool_call",
                "tool": tc.function.name,
                "summary": _tool_call_summary(tc.function.name, args),
            })
            if tc.function.name == "http_request":
                url = _clean_assistant_url(args.get("url") or "")
                args["url"] = url
                if not url:
                    result = {"ok": False, "error": "http_request 缺少 url"}
                elif not _assistant_url_allowed(url, target_host):
                    result = {
                        "ok": False,
                        "error": (f"http_request 仅允许访问目标 {target_host} 及其子域。"
                                  "助手只做本 finding 的定向复核，不要请求其他主机。"),
                    }
                else:
                    result = executor.http_request(
                        url=url, method=args.get("method", "GET"),
                        headers=args.get("headers"), data=args.get("data"),
                        json_body=args.get("json_body"), follow_redirects=args.get("follow_redirects", False),
                        timeout=20,
                        confirm_destructive=args.get("confirm_destructive", False),
                        confirm_reason=args.get("confirm_reason") or "",
                    )
            elif tc.function.name == "run_shell":
                command = _clean_shell_command(args.get("command") or "")
                args["command"] = command
                timeout = _safe_timeout(args.get("timeout"), default=30, upper=90)
                args["timeout"] = timeout
                if not command:
                    result = {"ok": False, "error": "run_shell 缺少 command"}
                else:
                    _bad_urls = [u for u in _URL_RE.findall(command)
                                 if not _assistant_url_allowed(u, target_host)]
                    if _bad_urls:
                        result = {
                            "ok": False,
                            "error": (f"run_shell 中含目标 {target_host} 之外的出网地址"
                                      f"（{_bad_urls[0][:120]}）。助手只允许访问该 finding "
                                      "的目标及其子域，防止被目标内容注入后当内网跳板。"),
                        }
                    else:
                        result = executor.run_shell(
                            command, timeout=timeout,
                            confirm_destructive=args.get("confirm_destructive", False),
                            confirm_reason=args.get("confirm_reason") or "",
                        )
            elif tc.function.name == "propose_report_edits":
                result = _normalize_proposed_edits(args)
                if result.get("ok") and result.get("edits"):
                    suggested_edits = result["edits"]
                    emit({"type": "suggested_edits", "edits": suggested_edits})
            else:
                result = {"ok": False, "error": f"未知工具: {tc.function.name}"}
            tool_logs.append({"tool": tc.function.name, "args": args, "result": result})
            emit({
                "type": "tool_result",
                "tool": tc.function.name,
                "summary": _tool_result_summary(tc.function.name, result),
            })
            messages.append({
                "role": "tool",
                "tool_call_id": tc.id,
                    "content": json.dumps(result, ensure_ascii=False)[:3500],
                })

    answer = _fallback_answer(tool_logs)
    emit({"type": "final", "text": answer, "suggested_edits": suggested_edits})
    return {"answer": answer, "tool_logs": tool_logs, "suggested_edits": suggested_edits}


def _fallback_answer(tool_logs: list[dict]) -> str:
    """模型最终没给文字时，基于已执行的工具动作兜底生成一段可读摘要，避免『啥也没返回』。"""
    if not tool_logs:
        return "我没有需要补充验证的动作。请把问题说得更具体些，例如让我判断某条证据是否成立、或要求我重新 curl 某个接口看状态码。"
    lines = ["我执行了以下验证动作，但模型未给出文字总结，先把关键结果列给你："]
    for i, log in enumerate(tool_logs, 1):
        name = log.get("tool", "")
        summary = _tool_call_summary(name, log.get("args") or {})
        res = _tool_result_summary(name, log.get("result") or {})
        lines.append(f"{i}. `{summary}` → {res}")
    lines.append("\n如需进一步解读，请追问。")
    return "\n".join(lines)


@router.post("/findings/{finding_id}/assistant")
async def report_assistant(finding_id: str, req: ReportAssistantRequest,
                           session: AsyncSession = Depends(get_session)):
    """报告底部的小助手：围绕当前漏洞答疑，也可做少量受控验证动作。"""
    msg = (req.message or "").strip()
    if not msg:
        raise HTTPException(400, "请输入问题或操作指令")
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    task = await session.get(Task, f.task_id)
    if not task:
        raise HTTPException(404, "任务不存在")

    persisted = _sanitize_assistant_messages(f.assistant_messages)
    if not persisted:
        persisted = _default_assistant_messages()
    llm_req = ReportAssistantRequest(message=msg, history=persisted[-_ASSISTANT_HISTORY_TURNS:])

    loop = asyncio.get_running_loop()
    tool_logs = []
    cancel_event = threading.Event()
    # 并发信号量：报告助手与 worker/reviewer/killsweep 共用 AGENT_EXECUTOR，
    # 必须封顶并发，避免一堆助手请求把池子占满拖垮挖掘。
    assistant_sem = agent_semaphore("assistant")
    await assistant_sem.acquire()
    try:
        future = loop.run_in_executor(
            AGENT_EXECUTOR, lambda: _run_report_assistant(f, r, task, llm_req, cancel_event),
        )
    except BaseException:
        assistant_sem.release()
        raise

    def _release_assistant(fut) -> None:
        assistant_sem.release()
        _consume_future_exception(fut)

    future.add_done_callback(_release_assistant)
    try:
        result = await asyncio.wait_for(asyncio.shield(future), timeout=_ASSISTANT_WALL_TIMEOUT)
        tool_logs = result.get("tool_logs") or []
        suffix = f"\n\n（已执行 {len(tool_logs)} 个辅助动作）" if tool_logs else ""
        assistant_content = (result.get("answer") or "已完成。") + suffix
    except asyncio.TimeoutError:
        cancel_event.set()
        future.add_done_callback(_consume_future_exception)
        assistant_content = f"报告助手执行超时（>{int(_ASSISTANT_WALL_TIMEOUT)}s），已触发底层工具清理。"
    except (LLMError, RuntimeError) as e:
        assistant_content = _assistant_unavailable_message(e)
    except Exception as e:
        assistant_content = _assistant_unavailable_message(e)
    f.assistant_messages = _sanitize_assistant_messages(
        persisted + [{"role": "user", "content": msg}, {"role": "assistant", "content": assistant_content}],
    )
    await session.commit()
    return {
        "answer": assistant_content,
        "tool_logs": tool_logs,
        "messages": f.assistant_messages,
    }


def _sse(event: dict) -> str:
    return f"data: {json.dumps(event, ensure_ascii=False)}\n\n"


@router.post("/findings/{finding_id}/assistant/stream")
async def report_assistant_stream(finding_id: str, req: ReportAssistantRequest,
                                  request: Request,
                                  session: AsyncSession = Depends(get_session)):
    """流式版报告助手：用 SSE 实时推送『分析 / 调用工具 / 工具结果 / 最终答复』每一步。"""
    msg = (req.message or "").strip()
    if not msg:
        raise HTTPException(400, "请输入问题或操作指令")
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    task = await session.get(Task, f.task_id)
    if not task:
        raise HTTPException(404, "任务不存在")

    persisted = _sanitize_assistant_messages(f.assistant_messages)
    if not persisted:
        persisted = _default_assistant_messages()
    llm_req = ReportAssistantRequest(message=msg, history=persisted[-_ASSISTANT_HISTORY_TURNS:])

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()
    cancel_event = threading.Event()

    def _emit(ev: dict) -> None:
        # 工作线程里调用：线程安全地把事件投递到 asyncio 队列。
        loop.call_soon_threadsafe(queue.put_nowait, ev)

    async def _gen():
        assistant_sem = agent_semaphore("assistant")
        await assistant_sem.acquire()
        try:
            future = loop.run_in_executor(
                AGENT_EXECUTOR,
                lambda: _run_report_assistant(f, r, task, llm_req, cancel_event, emit=_emit),
            )
        except BaseException:
            assistant_sem.release()
            raise

        def _release_assistant(fut) -> None:
            assistant_sem.release()
            _consume_future_exception(fut)
            loop.call_soon_threadsafe(queue.put_nowait, {"type": "__done__"})

        future.add_done_callback(_release_assistant)

        final_answer = ""
        tool_count = 0
        timed_out = False
        client_gone = False
        suggested_edits = None
        deadline = loop.time() + _ASSISTANT_WALL_TIMEOUT
        try:
            yield _sse({"type": "start"})
            while True:
                if await request.is_disconnected():
                    cancel_event.set()
                    client_gone = True
                    break
                remain = deadline - loop.time()
                if remain <= 0:
                    cancel_event.set()
                    timed_out = True
                    break
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=min(1.0, remain))
                except asyncio.TimeoutError:
                    continue
                if ev.get("type") == "__done__":
                    break
                if ev.get("type") == "final":
                    final_answer = ev.get("text") or final_answer
                    if ev.get("suggested_edits"):
                        suggested_edits = ev["suggested_edits"]
                if ev.get("type") == "suggested_edits" and ev.get("edits"):
                    suggested_edits = ev["edits"]
                if ev.get("type") == "tool_call":
                    tool_count += 1
                yield _sse(ev)
        finally:
            # 取回真实结果（含完整 answer / tool_logs），落库历史。
            try:
                result = await asyncio.wait_for(asyncio.shield(future), timeout=5)
                final_answer = result.get("answer") or final_answer
                tool_count = len(result.get("tool_logs") or []) or tool_count
                suggested_edits = result.get("suggested_edits") or suggested_edits
            except (LLMError, RuntimeError) as e:
                if not final_answer:
                    final_answer = _assistant_unavailable_message(e)
            except Exception:
                # future 已失败但异常类型非预期时，仍避免把池耗尽伪装成「已完成」
                if not final_answer and future.done() and not future.cancelled():
                    exc = future.exception()
                    if exc is not None:
                        final_answer = _assistant_unavailable_message(exc)
            if timed_out and not final_answer:
                final_answer = f"报告助手执行超时（>{int(_ASSISTANT_WALL_TIMEOUT)}s），已触发底层工具清理。"
            if client_gone and not final_answer:
                final_answer = "已停止。"
            if not final_answer:
                final_answer = "已完成。"
            suffix = f"\n\n（已执行 {tool_count} 个辅助动作）" if tool_count else ""
            stored = final_answer + suffix
            try:
                f.assistant_messages = _sanitize_assistant_messages(
                    persisted + [
                        {"role": "user", "content": msg},
                        {"role": "assistant", "content": stored},
                    ],
                )
                await session.commit()
            except Exception:
                await session.rollback()
            yield _sse({
                "type": "done",
                "answer": stored,
                "tool_count": tool_count,
                "suggested_edits": suggested_edits,
            })

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",  # 禁用 Nginx 缓冲，确保 SSE 实时
            "Connection": "keep-alive",
        },
    )


@router.patch("/results/{finding_id}")
async def user_review(finding_id: str, req: UserReviewRequest,
                      session: AsyncSession = Depends(get_session)):
    """用户复审：调整等级 / 通过-不通过 / 编辑内容 / 备注 / 标记已提交。"""
    r = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    if not r:
        raise HTTPException(404, "审核记录不存在")
    previous_user_status = r.user_status
    trigger_killsweep = False
    killsweep_skipped_reason = ""
    task_id = r.task_id
    f = await session.get(Finding, finding_id)
    tgt = await session.get(Target, f.target_id) if f else None
    # 内容/等级/备注任一变化即落一份版本快照（审计留痕 + 可回滚）
    content_changed = req.user_edits is not None or req.user_severity is not None or req.user_notes is not None
    if req.user_status is not None:
        if req.user_status not in ("passed", "rejected", "pending"):
            raise HTTPException(400, "user_status 非法")
        r.user_status = req.user_status
        r.user_reviewed_at = _now()
        trigger_killsweep = (
            req.user_status == "passed"
            and previous_user_status != "passed"
            and r.verdict == "accepted"
        )
        if trigger_killsweep and tgt and tgt.source == "killsweep":
            trigger_killsweep = False
            killsweep_skipped_reason = "该漏洞来自通杀验证目标，已断开通杀递归触发"
    if req.user_severity is not None:
        r.user_severity = req.user_severity
    if req.user_notes is not None:
        r.user_notes = req.user_notes
    if req.user_edits is not None:
        r.user_edits = req.user_edits
    if req.submitted is not None:
        r.submitted = req.submitted
    if content_changed and f:
        note = "人工编辑报告内容"
        if req.user_edits is not None and req.user_severity is None and req.user_notes is None:
            note = "人工编辑报告内容"
        elif req.user_severity is not None and req.user_edits is None and req.user_notes is None:
            note = "人工调整漏洞等级"
        elif req.user_notes is not None and req.user_edits is None and req.user_severity is None:
            note = "补充人工复审备注"
        await _snapshot_report_version(session, f, r, source="user_edit", note=note)
    auto_distilled = False
    if req.user_status in ("passed", "rejected") and f is not None:
        try:
            from app.agents.intel import apply_human_review_feedback

            await apply_human_review_feedback(
                session,
                f,
                r,
                user_status=req.user_status,
                user_notes=r.user_notes or "",
                user_edits=r.user_edits or {},
            )
        except Exception:
            pass
        if req.user_status == "passed":
            eff_sev = (req.user_severity or r.user_severity or r.severity_final or f.severity_claimed or "").strip().lower()
            if eff_sev in ("critical", "high", "严重", "高危"):
                try:
                    from app.agents.knowledge import distill_finding_to_kb

                    await distill_finding_to_kb(session, f.id, commit=False)
                    auto_distilled = True
                except Exception:
                    pass
    await session.commit()
    if req.user_status == "rejected" and f is not None:
        try:
            from app.agents.knowledge import refresh_kb_cache
            from app.knowledge_memory.vector_store import VectorExperienceStore

            await refresh_kb_cache(session)
            VectorExperienceStore().revoke_by_source(
                f"finding:{f.id}",
                reason=str(r.user_notes or "human_rejected")[:300],
            )
        except Exception:
            pass
    if auto_distilled:
        try:
            from app.agents.knowledge import refresh_kb_cache

            await refresh_kb_cache(session)
        except Exception:
            pass
    killsweep_triggered = False
    if trigger_killsweep:
        # 只有人工复审通过才启动通杀 Hunter；AI accepted 只是进入复审队列。
        from app.orchestrator import manager
        killsweep_triggered = await manager.trigger_killsweep(task_id, finding_id)
    return {
        "ok": True,
        "killsweep_triggered": killsweep_triggered,
        "killsweep_skipped_reason": killsweep_skipped_reason,
    }


@router.get("/findings/{finding_id}/versions")
async def report_versions(finding_id: str, session: AsyncSession = Depends(get_session)):
    """报告版本历史：按时间倒序列出该 finding 的所有快照。"""
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    rows = (await session.execute(
        select(ReportVersion).where(ReportVersion.finding_id == finding_id)
        .order_by(ReportVersion.version.desc())
    )).scalars().all()
    return [
        {
            "version": v.version,
            "source": v.source,
            "note": v.note,
            "created_at": to_cst_iso(v.created_at),
            "snapshot": v.snapshot,
        }
        for v in rows
    ]


class VersionRestoreRequest(BaseModel):
    note: str = ""


@router.post("/findings/{finding_id}/versions/{version}/restore")
async def restore_report_version(finding_id: str, version: int,
                                 req: VersionRestoreRequest | None = None,
                                 session: AsyncSession = Depends(get_session)):
    """回滚到指定版本：把快照写回 Review.user_edits（生效字段），并落一条新版本留痕。"""
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    if not r:
        raise HTTPException(404, "审核记录不存在")
    v = (await session.execute(
        select(ReportVersion).where(ReportVersion.finding_id == finding_id, ReportVersion.version == version)
    )).scalar_one_or_none()
    if not v:
        raise HTTPException(404, "版本不存在")
    snap = v.snapshot or {}
    edits = dict(r.user_edits or {})
    for key in ("title", "description", "affected_scope", "steps", "poc"):
        if key in snap:
            edits[key] = snap[key]
    r.user_edits = edits
    if snap.get("severity"):
        r.user_severity = snap["severity"]
    if snap.get("user_notes"):
        r.user_notes = snap["user_notes"]
    note = (req.note if req else "") or f"回滚到 v{version}"
    await _snapshot_report_version(session, f, r, source="system", note=note)
    await session.commit()
    return {"ok": True, "version": version, "note": note}


class DeepenRequest(BaseModel):
    directive: str  # 人工附带的深挖指令：告诉 worker 这一轮去把什么打穿


@router.post("/results/{finding_id}/deepen")
async def user_deepen(finding_id: str, req: DeepenRequest,
                      session: AsyncSession = Depends(get_session)):
    """人工复审「继续深挖」：把该 finding 对应目标带定向指令重新入队，让 worker 再挖一轮。
    与 AI 审核打回深挖走同一套回炉逻辑（原 finding superseded + 目标拉到队首）。"""
    directive = (req.directive or "").strip()
    if not directive:
        raise HTTPException(400, "请填写深挖指令（告诉 worker 这一轮去把什么打穿）")
    f = await session.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "漏洞不存在")
    r = (await session.execute(select(Review).where(Review.finding_id == finding_id))).scalar_one_or_none()
    tgt = await session.get(Target, f.target_id)
    task_row = await session.get(Task, f.task_id) if f.task_id else None
    ok, suffix = apply_deepen(session, f, tgt, directive, source="user",
                              cap=deepen_cap_for(task_row))
    if not ok:
        # 深挖失败：回滚一切改动，绝不把 user_status 污染成 deepening，
        # 否则该漏洞会从复审/驳回列表消失又进不了深挖，变成查不到的"幽灵数据"。
        await session.rollback()
        raise HTTPException(409, f"无法深挖：{suffix.strip(' →')}")
    if r:
        # 把这次人工动作记到审核记录上：复审备注 + 标记非通过非驳回（已回炉，从复审/驳回列表移走）
        r.deepen_directive = directive
        r.user_notes = ((r.user_notes or "") + f"\n[人工继续深挖] {directive}").strip()
        r.user_status = "deepening"
        r.user_reviewed_at = _now()
    await session.commit()
    return {"ok": True, "message": suffix.strip(" →")}
