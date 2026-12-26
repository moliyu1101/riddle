"""升级三 & 升级四核心后端接口：
1. 任务多智能体实时会话视图（Lead / Planner / Reverse / Audit / Workers 结构化步骤流与实时纠偏）
2. 任务顶栏一键热切模型（Live Task Model Switcher）
3. 任务解包产物与工作空间安全文件树浏览（APK / 小程序 / 固件归档展开 + 证据截图预览）
4. 漏洞四级血缘溯源链（Asset → Intent/Session → Tool Calls → Traffic）与零 LLM 确定性回归重放
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import asyncio
import json
import mimetypes
import os
import re
import shutil
import sqlite3
import tarfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import worker_config
from app.db.models import (
    ChatConversation,
    ExplorationIntent,
    Finding,
    Review,
    Target,
    Task,
    TaskEvent,
    to_cst_iso,
)
from app.db.session import DB_PATH, IS_SQLITE, SessionLocal, get_session
from app.fusion import intercept
from app.fusion.regression_suite import (
    ensure_regression_schema,
    replay_finding_regression,
    sync_regressions_from_findings,
)
from app.fusion.scope_guard import normalize_host, root_domain
from app.orchestrator import manager
from app.security import auth_enabled, resolve_role, token_from_headers
from app.settings_service import (
    effective_settings,
    public_settings_view,
    refresh_cache,
    resolve_llm_config,
    secret_ref,
)

router = APIRouter(prefix="/api/hub", tags=["sessions-lineage"])

_TEXT_EXTS = {
    ".md", ".txt", ".json", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".wxss", ".wxml",
    ".html", ".htm", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties",
    ".py", ".sh", ".bash", ".php", ".java", ".go", ".c", ".h", ".sql", ".env", ".log", ".jsonl",
    ".gradle", ".pro", ".smali", ".plist",
}
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp"}
_ARCHIVE_EXTS = (".apk", ".zip", ".jar", ".war", ".tar", ".tgz", ".tar.gz")
_MAX_ARCHIVE_EXTRACT_FILES = 160
_MAX_SINGLE_EXTRACT_BYTES = 2 * 1024 * 1024
_MAX_PREVIEW_BYTES = 128 * 1024


def _require_writable(request: Request) -> None:
    if not auth_enabled():
        return
    role = resolve_role(token_from_headers(request.headers))
    if role != "full":
        raise HTTPException(status_code=403, detail="当前令牌仅允许只读操作")


def _require_non_observer(request: Request) -> None:
    if auth_enabled() and resolve_role(token_from_headers(request.headers)) == "observer":
        raise HTTPException(status_code=403, detail="观摩模式不允许查看原始报文或工作空间文件")


def _workspace_root_for_task(task_id: str, db_path: str | Path | None = None) -> Path:
    safe_tid = re.sub(r"[^a-zA-Z0-9_-]+", "_", (task_id or "task"))[:64]
    root = Path(db_path or DB_PATH).resolve().parent / "task_workspaces" / safe_tid
    root.mkdir(parents=True, exist_ok=True)
    return root


def _classify_file_kind(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in _IMAGE_EXTS:
        return "image"
    if ext in _TEXT_EXTS or Path(rel_path).name in ("Dockerfile", "Makefile", "AndroidManifest.xml"):
        return "code"
    return "binary"


_SESSION_NOISE_KINDS = frozenset({"llm_round_start", "worker_start", "worker_heartbeat"})
_TOKEN_USAGE_LOCK = threading.Lock()
_TOKEN_USAGE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_TOKEN_USAGE_TTL_SECONDS = 5.0

_STATUS_QUESTION_MARKERS = (
    "怎么样", "咋样", "如何", "进度", "进展", "状态", "汇报", "总结",
    "有什么发现", "发现什么", "扫出", "查到", "结果如何", "卡住", "在干嘛", "在做什么",
)


def _is_status_question(text: str) -> bool:
    t = (text or "").strip().lower()
    if not t:
        return False
    # If the user gives an imperative attack verb, treat as a steering directive rather than pure query.
    action_verbs = ("优先", "测试", "绕过", "尝试", "注入", "爆破", "扫", "抓", "重探", "打一下", "继续测", "停止", "跳过", "focus", "test ")
    if any(v in t for v in action_verbs) and not any(q in t for q in ("怎么样", "进度", "汇报", "总结")):
        return False
    return any(m in t for m in _STATUS_QUESTION_MARKERS) or (t.endswith("?") or t.endswith("？"))


def _event_to_session_step(ev: TaskEvent, idx: int) -> dict[str, Any]:
    payload = ev.payload if isinstance(ev.payload, dict) else {}
    kind = str(ev.kind or "event")
    msg = str(ev.message or "")
    ts = to_cst_iso(ev.ts)

    if kind in ("worker_reply", "planner_reply", "assistant_reply"):
        step_type = "assistant"
        title = "实时回复"
        detail = str(payload.get("text") or msg)
    elif kind in ("worker_thought", "worker_reflect", "planner_round", "tool_update_cognition"):
        step_type = "thought"
        title = "态势推理与规划" if kind == "planner_round" else "思考推理"
        detail = str(payload.get("text") or payload.get("thought") or msg)
    elif kind == "finding_submitted" or kind == "finding":
        step_type = "finding"
        title = str(payload.get("title") or msg or "提交漏洞发现")
        detail = msg
    elif kind in ("worker_directive", "worker_directive_queued"):
        step_type = "directive"
        title = "人工实时干预指令"
        detail = str(payload.get("directive") or msg)
    elif kind.startswith("tool_") or kind in ("escalate_http", "escalate_shell", "reverse_start", "reverse_done"):
        step_type = "tool_use"
        tool_name = str(payload.get("tool") or kind.replace("tool_", ""))
        cmd_or_url = str(payload.get("command") or payload.get("url") or "")
        method = str(payload.get("method") or "")
        prefix = f"{method} {cmd_or_url}".strip() if method else cmd_or_url
        title = f"{tool_name}" + (f" · {prefix[:90]}" if prefix else "")
        parts = [p for p in (prefix, msg, str(payload.get("text") or ""), str(payload.get("error") or "")) if p]
        detail = "\n".join(dict.fromkeys(parts))
    elif ev.level == "error" or kind.endswith("_error") or kind in ("llm_error", "tool_exception"):
        step_type = "error"
        title = kind
        detail = str(payload.get("error") or msg)
    else:
        step_type = "milestone"
        title = kind
        detail = msg

    return {
        "id": f"ev_{ev.id or idx}",
        "step_type": step_type,
        "kind": kind,
        "agent": str(ev.agent or "system"),
        "level": str(ev.level or "info"),
        "title": title[:160],
        "summary": msg[:240],
        "detail": detail[:6000],
        "tool_name": str(payload.get("tool") or (kind.replace("tool_", "") if kind.startswith("tool_") else "")),
        "finding_id": str(payload.get("finding_id") or ""),
        "round": payload.get("round"),
        "ts": ts,
    }


def _read_task_token_usage(task_id: str, db_path: str | Path | None = None) -> dict[str, Any]:
    target_db = str(db_path or DB_PATH)
    cache_key = f"{target_db}::{task_id}"
    now_mono = time.monotonic()
    with _TOKEN_USAGE_LOCK:
        cached = _TOKEN_USAGE_CACHE.get(cache_key)
        if cached and (now_mono - cached[0]) < _TOKEN_USAGE_TTL_SECONDS:
            return dict(cached[1])
    out = {
        "prompt_tokens": 0,
        "cache_hit_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
    }
    try:
        conn = _gateway_connect(target_db, timeout=4.0)
        conn.row_factory = sqlite3.Row
        try:
            tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "fusion_budget_ledger" in tables:
                row = conn.execute(
                    """
                    SELECT COALESCE(SUM(prompt_tokens), 0) AS p,
                           COALESCE(SUM(cache_hit_tokens), 0) AS c,
                           COALESCE(SUM(completion_tokens), 0) AS o,
                           COALESCE(SUM(total_tokens), 0) AS t,
                           COALESCE(SUM(cost_usd), 0.0) AS usd
                    FROM fusion_budget_ledger
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if row:
                    out["prompt_tokens"] = int(row["p"] or 0)
                    out["cache_hit_tokens"] = int(row["c"] or 0)
                    out["completion_tokens"] = int(row["o"] or 0)
                    out["total_tokens"] = int(row["t"] or 0)
                    out["cost_usd"] = round(float(row["usd"] or 0.0), 4)
        finally:
            conn.close()
    except Exception:
        pass
    with _TOKEN_USAGE_LOCK:
        if len(_TOKEN_USAGE_CACHE) > 256:
            _TOKEN_USAGE_CACHE.clear()
        _TOKEN_USAGE_CACHE[cache_key] = (now_mono, dict(out))
    return out


async def _ensure_task_lead_conversation(task: Task) -> str:
    conv_id = f"task_lead_{task.id[:24]}"
    async with SessionLocal() as s:
        existing = await s.get(ChatConversation, conv_id)
        if existing is None:
            now = datetime.now(timezone.utc)
            cfg = resolve_llm_config(task)
            conv = ChatConversation(
                id=conv_id,
                title=f"主控协同 · {(task.name or task.id)[:40]}",
                agent_key="ops",
                model_override=cfg.model or "",
                pinned=False,
                created_at=now,
                updated_at=now,
            )
            s.add(conv)
            try:
                await s.commit()
            except IntegrityError:
                await s.rollback()
    return conv_id


def _build_model_options(task: Task) -> dict[str, Any]:
    view = public_settings_view()
    llm_view = view.get("llm") or {}
    cfg = resolve_llm_config(task)
    raw_cfg = dict(task.model_config_json or {})
    inherits = bool(raw_cfg.get("inherit_global", True)) and not any(
        str(raw_cfg.get(k) or "").strip() for k in ("model", "base_url")
    )

    options: list[dict[str, Any]] = []
    seen: set[str] = set()

    primary_model = str(llm_view.get("model") or "").strip()
    if primary_model:
        key = f"global::{primary_model}"
        seen.add(key)
        options.append({
            "id": "inherit",
            "label": f"{primary_model}（跟随全局激活）",
            "model": primary_model,
            "base_url": str(llm_view.get("base_url") or ""),
            "protocol": str(llm_view.get("protocol") or "auto"),
            "inherit_global": True,
        })

    for m in llm_view.get("models") or []:
        ms = str(m or "").strip()
        if ms and f"global::{ms}" not in seen:
            seen.add(f"global::{ms}")
            options.append({
                "id": f"main:{ms}",
                "label": f"{ms}（主端点备选）",
                "model": ms,
                "base_url": str(llm_view.get("base_url") or ""),
                "protocol": str(llm_view.get("protocol") or "auto"),
                "inherit_global": False,
            })

    for idx, p in enumerate(llm_view.get("providers") or []):
        pm = str(p.get("model") or "").strip()
        pname = str(p.get("name") or f"端点 {idx + 1}")
        if pm:
            options.append({
                "id": f"pool:{idx}:{pm}",
                "label": f"{pname} · {pm}",
                "model": pm,
                "base_url": str(p.get("base_url") or ""),
                "protocol": str(p.get("protocol") or "auto"),
                "key_ref": str(p.get("key_ref") or ""),
                "inherit_global": False,
            })

    eff_model = (
        str(raw_cfg.get("model") or "").strip()
        if (not inherits and str(raw_cfg.get("model") or "").strip())
        else (cfg.model or primary_model or "未配置模型")
    )
    eff_protocol = (
        str(raw_cfg.get("protocol") or "").strip()
        if (not inherits and str(raw_cfg.get("protocol") or "").strip())
        else (cfg.protocol or "auto")
    )
    eff_base_url = (
        str(raw_cfg.get("base_url") or "").strip()
        if (not inherits and str(raw_cfg.get("base_url") or "").strip())
        else (cfg.base_url or "")
    )

    return {
        "current_model": eff_model,
        "current_protocol": eff_protocol,
        "current_base_url": eff_base_url,
        "inherit_global": inherits,
        "options": options,
    }


# ══════════════════════════════════════════════════════════════════════════════
# 1. 任务多智能体会话列表、单会话步骤流与实时下发指令
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/tasks/{task_id}/sessions")
async def api_list_task_sessions(
    task_id: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    _require_non_observer(request)
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")

    lead_conv_id = await _ensure_task_lead_conversation(task)

    board = manager.board_snapshot(task_id) if hasattr(manager, "board_snapshot") else {}
    live_workers_list = board.get("live_workers") or []
    live_target_ids = {
        str(w.get("target_id") or "")
        for w in live_workers_list
        if isinstance(w, dict) and w.get("target_id")
    }

    total_workers = int(
        (await session.execute(select(func.count()).select_from(Target).where(Target.task_id == task_id))).scalar() or 0
    )

    findings_rows = (
        await session.execute(
            select(Finding.target_id, func.count())
            .where(Finding.task_id == task_id, Finding.status != "superseded")
            .group_by(Finding.target_id)
        )
    ).all()
    finding_counts: dict[str, int] = {str(tid): int(cnt or 0) for tid, cnt in findings_rows if tid}

    # Scalar target columns ordered with live/scanning targets first so active workers are always visible
    target_rows = (
        await session.execute(
            select(Target.id, Target.title, Target.host, Target.url, Target.status, Target.priority_score)
            .where(Target.task_id == task_id)
            .order_by(
                case((Target.status.in_(("scanning", "assigned")), 0), else_=1),
                Target.priority_score.desc(),
                Target.created_at.asc(),
            )
            .limit(200)
        )
    ).all()

    intent_count = int(
        (await session.execute(select(func.count()).select_from(ExplorationIntent).where(ExplorationIntent.task_id == task_id))).scalar() or 0
    )

    # SQL-level event counts by agent (no full payload scan!)
    agent_ev_rows = (
        await session.execute(
            select(TaskEvent.agent, func.count())
            .where(TaskEvent.task_id == task_id)
            .group_by(TaskEvent.agent)
        )
    ).all()
    agent_counts = {str(ag or ""): int(cnt or 0) for ag, cnt in agent_ev_rows}
    planner_ev_count = agent_counts.get("planner", 0)
    reverse_ev_count = agent_counts.get("reverse_agent", 0) + agent_counts.get("cyberspace_scout", 0)
    audit_ev_count = sum(
        cnt for ag, cnt in agent_counts.items()
        if ag not in ("worker", "planner", "reverse_agent", "cyberspace_scout")
    )

    worker_ev_counts: dict[str, int] = {}
    if IS_SQLITE and target_rows:
        try:
            tgt_expr = func.json_extract(TaskEvent.payload, "$.target_id")
            wev_rows = (
                await session.execute(
                    select(tgt_expr, func.count())
                    .where(TaskEvent.task_id == task_id, TaskEvent.agent == "worker")
                    .group_by(tgt_expr)
                )
            ).all()
            worker_ev_counts = {str(tid): int(cnt or 0) for tid, cnt in wev_rows if tid}
        except Exception:
            worker_ev_counts = {}

    prof = dict(task.program_profile or {})
    cat = str(prof.get("task_category") or "web_src")
    meta = dict(prof.get("category_meta") or {})
    has_reverse_session = cat != "web_src" or reverse_ev_count > 0 or bool(meta.get("staged_files"))

    # Accurate live status checks (zero false spinners!)
    from app.api.chat import is_conversation_busy

    lead_busy = is_conversation_busy(lead_conv_id)
    planner_running = bool(board.get("planner_running", False))

    worker_sessions: list[dict[str, Any]] = []
    for idx, (tid, title, host, url, t_status, _score) in enumerate(target_rows):
        tid_s = str(tid)
        is_live = tid_s in live_target_ids
        if is_live:
            st = "running"
        elif t_status == "done":
            st = "done"
        elif t_status == "dead":
            st = "blocked"
        else:
            st = "queued"
        label = title or host or url or f"目标 #{idx + 1}"
        worker_sessions.append({
            "key": f"worker:{tid_s}",
            "group": "workers",
            "index": idx + 1,
            "target_id": tid_s,
            "title": str(label)[:64],
            "subtitle": str(url or host or ""),
            "status": st,
            "findings_count": finding_counts.get(tid_s, 0),
            "event_count": worker_ev_counts.get(tid_s, 0),
        })

    # Keep live workers at the very top, then targets with findings, keeping original priority order otherwise
    worker_sessions.sort(key=lambda w: (0 if w["status"] == "running" else 1, -int(w["findings_count"] or 0), int(w["index"])))

    sessions_out: list[dict[str, Any]] = [
        {
            "key": "lead",
            "group": "lead",
            "title": "主 Agent · 协同会话",
            "subtitle": "下达全局战术指令或实时研判追问",
            "status": "running" if lead_busy else "idle",
            "conversation_id": lead_conv_id,
            "event_count": 0,
        },
        {
            "key": "planner",
            "group": "planner",
            "title": "规划 Planner · 态势研判",
            "subtitle": f"意图队列 {intent_count} 条",
            "status": "running" if planner_running else ("done" if (planner_ev_count > 0 or intent_count > 0) else "idle"),
            "event_count": planner_ev_count + intent_count,
        },
    ]

    if has_reverse_session:
        stage_lbl = str(meta.get("pipeline_stage") or "ready")
        sessions_out.append({
            "key": "reverse",
            "group": "planner",
            "title": "逆向与测绘流水线",
            "subtitle": "客户端/固件解包与范围提取",
            "status": "blocked" if stage_lbl == "awaiting_scope_confirm" else ("done" if reverse_ev_count > 0 else "idle"),
            "event_count": reverse_ev_count,
        })

    sessions_out.append({
        "key": "audit",
        "group": "audit",
        "title": "系统事件 · 复核与调度",
        "subtitle": "收集器、AI 复审、通杀与模型切换",
        "status": "done" if audit_ev_count > 0 else "idle",
        "event_count": audit_ev_count,
    })

    pending_intercepts = intercept.list_intercepts(task_id=task_id, status="pending")

    return {
        "ok": True,
        "task_id": task.id,
        "task_name": task.name,
        "task_status": task.status,
        "task_brief": str(prof.get("task_brief") or task.fofa_query or ""),
        "lead_conversation_id": lead_conv_id,
        "model_info": _build_model_options(task),
        "token_usage": _read_task_token_usage(task_id),
        "pending_intercepts": pending_intercepts,
        "total_workers": total_workers,
        "sessions": sessions_out,
        "workers": worker_sessions,
    }


@router.get("/tasks/{task_id}/sessions/{session_key:path}/detail")
async def api_get_task_session_detail(
    task_id: str,
    session_key: str,
    request: Request,
    limit: int = Query(180, ge=20, le=500),
    session: AsyncSession = Depends(get_session),
):
    _require_non_observer(request)
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")

    skey = (session_key or "lead").strip()

    if skey == "lead":
        conv_id = await _ensure_task_lead_conversation(task)
        return {
            "ok": True,
            "session_key": "lead",
            "title": "主 Agent · 协同会话",
            "mode": "chat",
            "conversation_id": conv_id,
            "steps": [],
        }

    if skey == "planner":
        intents = (
            await session.execute(
                select(ExplorationIntent).where(ExplorationIntent.task_id == task_id).order_by(ExplorationIntent.created_at.asc()).limit(100)
            )
        ).scalars().all()
        ev_rows = (
            await session.execute(
                select(TaskEvent)
                .where(TaskEvent.task_id == task_id)
                .order_by(TaskEvent.id.desc())
                .limit(600)
            )
        ).scalars().all()
        steps: list[dict[str, Any]] = []
        for idx, ev in enumerate(reversed(ev_rows)):
            if str(ev.kind or "") in _SESSION_NOISE_KINDS:
                continue
            if ev.agent == "planner" or ev.kind in ("planner_round", "intent_completed", "planner_reply", "worker_directive"):
                steps.append(_event_to_session_step(ev, idx))
        for it in intents:
            refl_txt = json.dumps(it.reflection, ensure_ascii=False) if isinstance(it.reflection, dict) and it.reflection else ""
            steps.append({
                "id": f"intent_{it.id}",
                "step_type": "tool_use" if it.state in ("running", "done") else "thought",
                "kind": f"intent_{it.state}",
                "agent": "planner",
                "level": "info",
                "title": f"[{it.dimension}] {it.title}",
                "summary": f"状态：{it.state} · 目标：{it.host or '全局'}",
                "detail": "\n".join(
                    p for p in (
                        f"攻击假设：{it.hypothesis}" if it.hypothesis else "",
                        f"方向指引：{it.directive}" if it.directive else "",
                        f"状态：{it.state}（优先级 {it.priority}）",
                        f"反思沉淀：{refl_txt}" if refl_txt else "",
                    ) if p
                ),
                "tool_name": "dispatch_intent",
                "finding_id": "",
                "round": None,
                "ts": to_cst_iso(it.updated_at or it.created_at),
            })
        return {
            "ok": True,
            "session_key": "planner",
            "title": "规划 Planner · 态势研判",
            "mode": "stream",
            "steps": steps[-limit:],
        }

    if skey == "reverse":
        ev_rows = (
            await session.execute(
                select(TaskEvent)
                .where(TaskEvent.task_id == task_id)
                .order_by(TaskEvent.id.asc())
                .limit(400)
            )
        ).scalars().all()
        steps = [
            _event_to_session_step(ev, idx)
            for idx, ev in enumerate(ev_rows)
            if ev.agent in ("reverse_agent", "cyberspace_scout")
            or str(ev.kind or "").startswith("reverse_")
            or ev.kind in ("awaiting_scope_confirm", "scope_confirmed")
        ]
        prof = dict(task.program_profile or {})
        meta = dict(prof.get("category_meta") or {})
        for sf in meta.get("staged_files") or []:
            steps.insert(
                0,
                {
                    "id": f"sf_{sf.get('attachment_id', 'att')}",
                    "step_type": "tool_use",
                    "kind": "attachment_staged",
                    "agent": "reverse_agent",
                    "level": "info",
                    "title": f"挂载样本：{sf.get('filename', 'attachment')}",
                    "summary": str(sf.get("summary") or "已就绪等待逆向智能体解包"),
                    "detail": json.dumps(sf, ensure_ascii=False, indent=2)[:4000],
                    "tool_name": "stage_attachment",
                    "finding_id": "",
                    "round": None,
                    "ts": to_cst_iso(task.created_at),
                },
            )
        return {
            "ok": True,
            "session_key": "reverse",
            "title": "逆向与测绘流水线",
            "mode": "stream",
            "steps": steps[-limit:],
        }

    if skey == "audit":
        ev_rows = (
            await session.execute(
                select(TaskEvent)
                .where(
                    TaskEvent.task_id == task_id,
                    TaskEvent.agent != "worker",
                    TaskEvent.kind.notin_(tuple(_SESSION_NOISE_KINDS)),
                )
                .order_by(TaskEvent.id.desc())
                .limit(limit)
            )
        ).scalars().all()
        steps = [_event_to_session_step(ev, idx) for idx, ev in enumerate(reversed(ev_rows))]
        return {
            "ok": True,
            "session_key": "audit",
            "title": "系统事件 · 复核与调度",
            "mode": "stream",
            "steps": steps,
        }

    if skey.startswith("worker:"):
        target_id = skey.split(":", 1)[1].strip()
        tgt = await session.get(Target, target_id)
        if tgt is None or tgt.task_id != task_id:
            raise HTTPException(status_code=404, detail="目标 Worker 会话不存在")

        matched: list[TaskEvent] = []
        if IS_SQLITE:
            try:
                ev_rows = (
                    await session.execute(
                        select(TaskEvent)
                        .where(
                            TaskEvent.task_id == task_id,
                            TaskEvent.agent == "worker",
                            func.json_extract(TaskEvent.payload, "$.target_id") == target_id,
                            TaskEvent.kind.notin_(tuple(_SESSION_NOISE_KINDS)),
                        )
                        .order_by(TaskEvent.id.desc())
                        .limit(limit)
                    )
                ).scalars().all()
                matched = list(reversed(ev_rows))
            except Exception:
                matched = []

        if not matched:
            ev_rows = (
                await session.execute(
                    select(TaskEvent)
                    .where(
                        TaskEvent.task_id == task_id,
                        TaskEvent.agent == "worker",
                        TaskEvent.kind.notin_(tuple(_SESSION_NOISE_KINDS)),
                    )
                    .order_by(TaskEvent.id.desc())
                    .limit(min(limit * 4, 1600))
                )
            ).scalars().all()
            for ev in ev_rows:
                pl = ev.payload if isinstance(ev.payload, dict) else {}
                if str(pl.get("target_id") or "") == target_id:
                    matched.append(ev)
                    if len(matched) >= limit:
                        break
            matched.reverse()

        steps = [_event_to_session_step(ev, idx) for idx, ev in enumerate(matched)]

        t_findings = (
            await session.execute(
                select(Finding).where(Finding.task_id == task_id, Finding.target_id == target_id, Finding.status != "superseded")
            )
        ).scalars().all()
        existing_fids = {s.get("finding_id") for s in steps if s.get("finding_id")}
        for f in t_findings:
            if f.id not in existing_fids:
                steps.append({
                    "id": f"finding_{f.id}",
                    "step_type": "finding",
                    "kind": "finding_submitted",
                    "agent": "worker",
                    "level": "info",
                    "title": f"[{f.severity_claimed}] {f.title}",
                    "summary": f"{f.vuln_type} · {f.target_url}",
                    "detail": (f.description or "")[:2000],
                    "tool_name": "submit_finding",
                    "finding_id": f.id,
                    "round": None,
                    "ts": to_cst_iso(f.created_at),
                })

        return {
            "ok": True,
            "session_key": skey,
            "target_id": tgt.id,
            "title": tgt.title or tgt.host or tgt.url or tgt.id,
            "subtitle": tgt.url or tgt.host or "",
            "target_status": tgt.status,
            "mode": "stream",
            "steps": steps,
        }

    raise HTTPException(status_code=400, detail=f"未知会话标识：{skey}")


class _SteerSessionBody(BaseModel):
    session_key: str = "lead"
    message: str
    dimension: str = "custom_steer"


async def _build_session_reply(
    session: AsyncSession,
    task: Task,
    *,
    skey: str,
    user_text: str,
    tgt: Target | None = None,
    live_info: dict[str, Any] | None = None,
    mode: str = "",
    pure_question: bool = False,
) -> str:
    """Build an immediate, grounded natural-language reply for a user message/directive.

    Attempts a fast (8s hard timeout) LLM synthesis from real DB state/events; falls
    back seamlessly to a structured Chinese summary so the user ALWAYS receives an
    instant reply without fabricated claims.
    """
    is_worker = tgt is not None
    context_lines: list[str] = [f"任务：{task.name}（状态：{task.status}）"]
    fallback_lines: list[str] = []

    if is_worker and tgt is not None:
        label = tgt.title or tgt.host or tgt.url or tgt.id
        st_label = {
            "scanning": "正在执行",
            "assigned": "已分配执行",
            "queued": "排队等待中",
            "done": "已完成",
            "dead": "已终止/硬骨头",
            "skipped": "已跳过",
        }.get(str(tgt.status or ""), str(tgt.status or "未知"))
        context_lines.append(f"目标：{label}（{tgt.url or tgt.host}，状态：{st_label}，结论：{tgt.verdict or '暂无'}）")
        if live_info:
            r_no = live_info.get("round")
            act = str(live_info.get("action") or "").strip()
            context_lines.append(f"实时状态：在跑中 · 当前第 {r_no or '?'} 轮 · 正在：{act or '推理中'}")

        t_findings = (
            await session.execute(
                select(Finding.title, Finding.severity_claimed, Finding.vuln_type)
                .where(Finding.task_id == task.id, Finding.target_id == tgt.id, Finding.status != "superseded")
                .limit(10)
            )
        ).all()
        recent_evs: list[TaskEvent] = []
        if IS_SQLITE:
            try:
                recent_evs = list(
                    (
                        await session.execute(
                            select(TaskEvent)
                            .where(
                                TaskEvent.task_id == task.id,
                                TaskEvent.agent == "worker",
                                func.json_extract(TaskEvent.payload, "$.target_id") == tgt.id,
                                TaskEvent.kind.notin_(tuple(_SESSION_NOISE_KINDS | {"worker_directive", "worker_reply"})),
                            )
                            .order_by(TaskEvent.id.desc())
                            .limit(12)
                        )
                    ).scalars().all()
                )
            except Exception:
                recent_evs = []

        ev_summaries = []
        for ev in reversed(recent_evs[:8]):
            txt = (ev.message or "").strip()
            if not txt and isinstance(ev.payload, dict):
                txt = str(ev.payload.get("text") or ev.payload.get("command") or ev.payload.get("url") or "").strip()
            if txt:
                ev_summaries.append(f"- [{ev.kind}] {txt[:140]}")
        if ev_summaries:
            context_lines.append("最近执行轨迹：\n" + "\n".join(ev_summaries))
        if t_findings:
            context_lines.append("已提交漏洞：\n" + "\n".join(f"- [{sev}] {ft} ({vt})" for ft, sev, vt in t_findings))
        else:
            context_lines.append("已提交漏洞：暂无")

        if mode == "live_injected":
            fallback_lines.append(
                f"已收到你的指令「{user_text[:80]}」，并已实时注入当前运行中的 Worker（下一轮推理前优先执行）。"
            )
        elif pure_question:
            fallback_lines.append(f"当前目标 **{label}** 状态为「{st_label}」。")
        elif task.status in ("paused", "stopped"):
            fallback_lines.append(
                f"已记录你的指令并转为高优探索意图（重新入队），但当前任务处于「{task.status}」状态，恢复运行后将优先执行。"
            )
        else:
            fallback_lines.append(f"已收到指令，已为 **{label}** 创建高优复探意图并重新入队。")

        if live_info:
            fallback_lines.append(
                f"- **实时进度**：第 {live_info.get('round') or '?'} 轮，当前动作：{str(live_info.get('action') or '分析中')[:120]}"
            )
        if t_findings:
            fallback_lines.append(
                f"- **已发现漏洞 ({len(t_findings)})**：" + "；".join(f"[{sev}] {ft}" for ft, sev, _vt in t_findings[:4])
            )
        else:
            fallback_lines.append("- **已发现漏洞**：暂未提交确凿漏洞。")
        if ev_summaries:
            fallback_lines.append("- **最近动态**：\n" + "\n".join(ev_summaries[-3:]))
        if tgt.dead_reason:
            fallback_lines.append(f"- **终止/跳过原因**：{tgt.dead_reason[:180]}")
    else:
        t_counts_rows = (
            await session.execute(
                select(Target.status, func.count()).where(Target.task_id == task.id).group_by(Target.status)
            )
        ).all()
        t_counts = {str(st or ""): int(c or 0) for st, c in t_counts_rows}
        f_cnt = int(
            (await session.execute(select(func.count()).select_from(Finding).where(Finding.task_id == task.id, Finding.status != "superseded"))).scalar() or 0
        )
        i_counts_rows = (
            await session.execute(
                select(ExplorationIntent.state, func.count()).where(ExplorationIntent.task_id == task.id).group_by(ExplorationIntent.state)
            )
        ).all()
        i_counts = {str(st or ""): int(c or 0) for st, c in i_counts_rows}
        board = manager.board_snapshot(task.id) if hasattr(manager, "board_snapshot") else {}
        live_n = len(board.get("live_workers") or [])
        context_lines.append(
            f"资产概况：实时在跑 {live_n}，排队 {t_counts.get('queued', 0)}，完成 {t_counts.get('done', 0)}，终止/跳过 {t_counts.get('dead', 0) + t_counts.get('skipped', 0)}；漏洞数 {f_cnt}；意图 open={i_counts.get('open', 0)} / running={i_counts.get('running', 0)}。"
        )
        if pure_question:
            fallback_lines.append(f"当前任务 **{task.name}** 状态为「{task.status}」：")
        else:
            wake_note = "已唤醒 Planner 准备重规划。" if mode == "planner_intent_woken" else "已写入全局高优探索意图队列。"
            if task.status in ("paused", "stopped"):
                wake_note += f"（任务当前为「{task.status}」，恢复运行后将生效）"
            fallback_lines.append(f"已收到指令「{user_text[:80]}」，{wake_note}")
        fallback_lines.append(
            f"- **实时在跑**：{live_n} 个目标 Worker\n"
            f"- **目标进度**：完成 {t_counts.get('done', 0)} / 排队 {t_counts.get('queued', 0)} / 终止跳过 {t_counts.get('dead', 0) + t_counts.get('skipped', 0)}\n"
            f"- **探索意图**：待派发 {i_counts.get('open', 0)} / 执行中 {i_counts.get('running', 0)}\n"
            f"- **已提交漏洞**：{f_cnt} 条"
        )

    fallback = "\n".join(fallback_lines).strip()

    # Optional fast LLM synthesis (strictly bounded at 8s, zero blocking if no API key configured)
    try:
        cfg = resolve_llm_config(task)
        if not str(cfg.api_key or "").strip():
            return fallback
        from app.llm.client import LLMClient

        llm_client = LLMClient(cfg)
        prompt = (
            "你是知蠹 Riddle 的实时执行助手。请基于以下真实状态数据，用简洁、直接的中文回复用户的问题或指令。"
            "严禁编造任何未出现在数据中的漏洞、路径或进度，不要重复粘贴大段原始日志。\n\n"
            f"【实时上下文】\n{chr(10).join(context_lines)}\n\n"
            f"【用户消息】{user_text[:600]}\n"
            f"【系统动作】{mode}"
        )

        def _call() -> str:
            resp = llm_client.chat([{"role": "user", "content": prompt}])
            return str(getattr(resp, "content", "") or "").strip()

        ans = await asyncio.wait_for(asyncio.to_thread(_call), timeout=8.0)
        return ans[:2000] if ans else fallback
    except Exception:
        return fallback


@router.post("/tasks/{task_id}/sessions/steer")
async def api_steer_task_session(
    task_id: str,
    body: _SteerSessionBody,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    _require_writable(request)
    text = (body.message or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="指令内容不能为空")

    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")

    now = datetime.now(timezone.utc)
    skey = (body.session_key or "lead").strip()
    pure_q = _is_status_question(text)

    if skey.startswith("worker:"):
        target_id = skey.split(":", 1)[1].strip()
        tgt = await session.get(Target, target_id)
        if tgt is None or tgt.task_id != task_id:
            raise HTTPException(status_code=404, detail="目标不存在")

        board = manager.board_snapshot(task_id) if hasattr(manager, "board_snapshot") else {}
        live_info = next(
            (w for w in (board.get("live_workers") or []) if isinstance(w, dict) and str(w.get("target_id") or "") == target_id),
            None,
        )

        user_ev = TaskEvent(
            task_id=task_id,
            agent="worker",
            kind="worker_directive",
            level="info",
            message=f"人工指令: {text[:200]}",
            payload={"target_id": target_id, "directive": text[:1000]},
            ts=now,
        )
        session.add(user_ev)

        live_res = manager.inject_directive(task_id, target_id, text)
        if live_res.get("ok"):
            mode = "live_injected"
            ack_msg = "已实时注入在跑 Worker，并已生成当前进度回复"
        elif pure_q:
            mode = "status_replied"
            ack_msg = "已根据最新状态生成进度回复（未重复入队）"
        else:
            mode = "queued_intent"
            ack_msg = "已转化为高优探索意图并重新入队该目标"
            session.add(
                ExplorationIntent(
                    id=uuid.uuid4().hex[:16],
                    task_id=task_id,
                    host=(tgt.host or normalize_host(tgt.url or ""))[:255],
                    target_url=(tgt.url or "")[:500],
                    dimension=body.dimension[:40] or "custom_steer",
                    title=f"人工定向纠偏：{text[:60]}",
                    hypothesis=text[:600],
                    directive=text[:600],
                    priority=95,
                    state="open",
                    facts=[],
                    reflection={},
                    created_at=now,
                    updated_at=now,
                )
            )
            if tgt.status in ("done", "dead", "skipped"):
                tgt.status = "queued"

        await session.flush()
        reply_text = await _build_session_reply(
            session,
            task,
            skey=skey,
            user_text=text,
            tgt=tgt,
            live_info=live_info,
            mode=mode,
            pure_question=pure_q,
        )
        reply_ev = TaskEvent(
            task_id=task_id,
            agent="worker",
            kind="worker_reply",
            level="info",
            message=reply_text[:300],
            payload={"target_id": target_id, "text": reply_text[:2000], "mode": mode},
            ts=datetime.now(timezone.utc),
        )
        session.add(reply_ev)
        await session.commit()
        return {
            "ok": True,
            "mode": mode,
            "message": ack_msg,
            "user_step": _event_to_session_step(user_ev, 0),
            "reply_step": _event_to_session_step(reply_ev, 1),
        }

    # Planner / Lead / Audit 级全局战术指令或进度询问
    user_ev = TaskEvent(
        task_id=task_id,
        agent="planner",
        kind="worker_directive",
        level="info",
        message=f"人工指令: {text[:200]}",
        payload={"session_key": skey, "directive": text[:1000]},
        ts=now,
    )
    session.add(user_ev)

    if pure_q:
        mode = "status_replied"
        ack_msg = "已根据全局态势生成实时进度回复"
    else:
        session.add(
            ExplorationIntent(
                id=uuid.uuid4().hex[:16],
                task_id=task_id,
                host="",
                target_url="",
                dimension="human_priority",
                title=f"人工高优意图：{text[:60]}",
                hypothesis=text[:800],
                directive=text[:800],
                priority=98,
                state="open",
                facts=[],
                reflection={},
                created_at=now,
                updated_at=now,
            )
        )
        woken = manager.trigger_planner_wakeup(task_id) if hasattr(manager, "trigger_planner_wakeup") else False
        mode = "planner_intent_woken" if woken else "planner_intent"
        ack_msg = "已注入全局高优探索意图" + ("并唤醒 Planner" if woken else "")

    await session.flush()
    reply_text = await _build_session_reply(
        session,
        task,
        skey=skey,
        user_text=text,
        mode=mode,
        pure_question=pure_q,
    )
    reply_ev = TaskEvent(
        task_id=task_id,
        agent="planner",
        kind="planner_reply",
        level="info",
        message=reply_text[:300],
        payload={"session_key": skey, "text": reply_text[:2000], "mode": mode},
        ts=datetime.now(timezone.utc),
    )
    session.add(reply_ev)
    await session.commit()
    return {
        "ok": True,
        "mode": mode,
        "message": ack_msg,
        "user_step": _event_to_session_step(user_ev, 0),
        "reply_step": _event_to_session_step(reply_ev, 1),
    }


# ══════════════════════════════════════════════════════════════════════════════
# 2. 任务顶栏一键热切模型（Live Task Model Switcher）
# ══════════════════════════════════════════════════════════════════════════════

class _SwitchTaskModelBody(BaseModel):
    inherit_global: bool = False
    model: str = ""
    base_url: str = ""
    protocol: str = "auto"
    key_ref: str = ""


@router.put("/tasks/{task_id}/model")
async def api_switch_task_model(
    task_id: str,
    body: _SwitchTaskModelBody,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    _require_writable(request)
    await refresh_cache(session)
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")

    cur = dict(task.model_config_json or {})
    if body.inherit_global:
        next_cfg: dict[str, Any] = {"inherit_global": True}
        label = "跟随全局激活配置"
    else:
        if not body.model.strip():
            raise HTTPException(status_code=400, detail="请指定模型名称")
        next_cfg = {
            **cur,
            "inherit_global": False,
            "model": body.model.strip(),
            "protocol": (body.protocol or "auto").strip(),
        }
        if body.base_url.strip():
            next_cfg["base_url"] = body.base_url.strip()
        if body.key_ref.strip():
            next_cfg["key_ref"] = body.key_ref.strip()
            eff_llm = (effective_settings().get("llm") or {})
            for p in eff_llm.get("providers") or []:
                pk = str(p.get("api_key") or "").strip()
                if pk and secret_ref(pk) == body.key_ref.strip():
                    next_cfg["api_key"] = pk
                    break
        label = body.model.strip()

    task.model_config_json = next_cfg
    session.add(
        TaskEvent(
            task_id=task_id,
            agent="system",
            kind="worker_resume",
            level="info",
            message=f"任务模型已热切换为：{label}",
            payload={"model": label, "inherit_global": body.inherit_global},
            ts=datetime.now(timezone.utc),
        )
    )
    await session.commit()
    return {
        "ok": True,
        "task_id": task_id,
        "model_info": _build_model_options(task),
    }


# ══════════════════════════════════════════════════════════════════════════════
# 3. 任务工作空间与逆向解包产物文件树浏览
# ══════════════════════════════════════════════════════════════════════════════

def _safe_extract_archive_to_dir(archive_path: Path, dest_dir: Path) -> int:
    dest_dir.mkdir(parents=True, exist_ok=True)
    marker = dest_dir / ".extracted_ok"
    if marker.is_file():
        return 0

    extracted = 0
    dest_resolved = dest_dir.resolve()
    name_low = archive_path.name.lower()

    try:
        if name_low.endswith((".apk", ".zip", ".jar", ".war")) and zipfile.is_zipfile(archive_path):
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    if extracted >= _MAX_ARCHIVE_EXTRACT_FILES:
                        break
                    if info.is_dir() or info.file_size > _MAX_SINGLE_EXTRACT_BYTES:
                        continue
                    rel = Path(info.filename)
                    if rel.is_absolute() or ".." in rel.parts:
                        continue
                    target = (dest_resolved / rel).resolve()
                    if not target.is_relative_to(dest_resolved):
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, target.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    extracted += 1
        elif name_low.endswith((".tar", ".tgz", ".tar.gz")) and tarfile.is_tarfile(archive_path):
            with tarfile.open(archive_path, "r:*") as tf:
                for member in tf.getmembers():
                    if extracted >= _MAX_ARCHIVE_EXTRACT_FILES:
                        break
                    if not member.isfile() or member.size > _MAX_SINGLE_EXTRACT_BYTES:
                        continue
                    rel = Path(member.name)
                    if rel.is_absolute() or ".." in rel.parts:
                        continue
                    target = (dest_resolved / rel).resolve()
                    if not target.is_relative_to(dest_resolved):
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        with fobj, target.open("wb") as dst:
                            shutil.copyfileobj(fobj, dst)
                        extracted += 1
        else:
            # 普通单文件（如 .wxapkg / .json / .map / .bin / .png）：复制一份元信息或原文件（≤2MB）
            if archive_path.stat().st_size <= _MAX_SINGLE_EXTRACT_BYTES:
                target = dest_resolved / archive_path.name
                if not target.exists():
                    shutil.copy2(archive_path, target)
                    extracted += 1
    except Exception:
        pass

    marker.write_text(f"extracted={extracted}\n", encoding="utf-8")
    return extracted


def _materialize_and_list_workspace(
    task_dict: dict[str, Any],
    targets_info: list[dict[str, str]],
    *,
    db_path: str | Path | None = None,
) -> tuple[Path, list[dict[str, Any]], dict[str, Path]]:
    ws_root = _workspace_root_for_task(task_dict["id"], db_path)
    prof = dict(task_dict.get("program_profile") or {})
    meta = dict(prof.get("category_meta") or {})
    staged_files = list(meta.get("staged_files") or [])

    # 1) 写入任务配置与逆向提取摘要清单，确保任何任务打开工作空间都有可读全景元数据
    manifest_file = ws_root / "task_manifest.json"
    manifest_payload = {
        "task_id": task_dict["id"],
        "name": task_dict.get("name", ""),
        "category": prof.get("task_category", "web_src"),
        "pipeline_stage": meta.get("pipeline_stage", "ready"),
        "reverse_summary": meta.get("reverse_summary", ""),
        "derived_fofa_query": meta.get("derived_fofa_query", ""),
        "targets_count": len(targets_info),
        "staged_attachments": [
            {
                "filename": sf.get("filename"),
                "kind": sf.get("kind"),
                "size_bytes": sf.get("size_bytes"),
                "summary": sf.get("summary"),
                "discovered_urls": sf.get("discovered_urls", [])[:50],
                "routes": sf.get("routes", [])[:50],
            }
            for sf in staged_files
        ],
    }
    manifest_file.write_text(json.dumps(manifest_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # 2) 自动展开任务挂载的归档附件（APK / ZIP / 固件包 / 契约文件）
    for sf in staged_files:
        spath = Path(str(sf.get("staged_path") or ""))
        if spath.is_file():
            safe_sub = re.sub(r"[^a-zA-Z0-9_.\-\u4e00-\u9fff]+", "_", spath.stem)[:48] or "attachment"
            _safe_extract_archive_to_dir(spath, ws_root / f"attachments/{safe_sub}")

    virtual_map: dict[str, Path] = {}
    entries: list[dict[str, Any]] = []

    for p in sorted(ws_root.rglob("*")):
        if not p.is_file() or p.name.startswith("."):
            continue
        rel = p.relative_to(ws_root).as_posix()
        virtual_map[rel] = p
        entries.append({
            "path": rel,
            "name": p.name,
            "size_bytes": p.stat().st_size,
            "kind": _classify_file_kind(rel),
            "group": "attachments" if rel.startswith("attachments/") else "manifest",
        })

    # 3) 聚合关联目标在 work_root 下生成的证据文件（截图、流量 JSONL、脚本产物）
    work_root = Path(worker_config.work_root)
    if work_root.is_dir():
        candidate_prefixes: set[str] = set()
        for t in targets_info[:40]:
            for raw in (t.get("url") or "", t.get("host") or ""):
                if raw:
                    safe_prefix = "".join(c if c.isalnum() else "_" for c in raw)[:32].strip("_")
                    if len(safe_prefix) >= 4:
                        candidate_prefixes.add(safe_prefix.lower())

        if candidate_prefixes:
            for sub in sorted(work_root.iterdir())[:120]:
                if not sub.is_dir():
                    continue
                low_name = sub.name.lower()
                if not any(pref in low_name for pref in candidate_prefixes):
                    continue
                for fp in sorted(sub.rglob("*"))[:60]:
                    if not fp.is_file() or fp.name.startswith("."):
                        continue
                    vpath = f"targets/{sub.name}/{fp.relative_to(sub).as_posix()}"
                    virtual_map[vpath] = fp
                    entries.append({
                        "path": vpath,
                        "name": fp.name,
                        "size_bytes": fp.stat().st_size,
                        "kind": _classify_file_kind(vpath),
                        "group": "targets",
                    })

    return ws_root, entries[:300], virtual_map


@router.get("/tasks/{task_id}/workspace")
async def api_list_task_workspace(
    task_id: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    _require_non_observer(request)
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")

    t_rows = (
        await session.execute(select(Target.url, Target.host).where(Target.task_id == task_id).limit(50))
    ).all()
    t_info = [{"url": str(u or ""), "host": str(h or "")} for u, h in t_rows]
    t_dict = {"id": task.id, "name": task.name, "program_profile": task.program_profile or {}}

    _, entries, _ = await asyncio.to_thread(_materialize_and_list_workspace, t_dict, t_info)
    return {
        "ok": True,
        "task_id": task_id,
        "total_files": len(entries),
        "entries": entries,
    }


@router.get("/tasks/{task_id}/workspace/file")
async def api_read_task_workspace_file(
    task_id: str,
    request: Request,
    path: str = Query(...),
    raw: int = Query(0),
    session: AsyncSession = Depends(get_session),
):
    _require_non_observer(request)
    task = await session.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")

    t_rows = (
        await session.execute(select(Target.url, Target.host).where(Target.task_id == task_id).limit(50))
    ).all()
    t_info = [{"url": str(u or ""), "host": str(h or "")} for u, h in t_rows]
    t_dict = {"id": task.id, "name": task.name, "program_profile": task.program_profile or {}}

    _, _, virtual_map = await asyncio.to_thread(_materialize_and_list_workspace, t_dict, t_info)
    clean_rel = (path or "").strip().lstrip("/")
    real_file = virtual_map.get(clean_rel)
    if real_file is None or not real_file.is_file():
        raise HTTPException(status_code=404, detail="工作区文件不存在")

    mime, _ = mimetypes.guess_type(real_file.name)
    mime = mime or "application/octet-stream"
    kind = _classify_file_kind(clean_rel)

    if raw == 1:
        # 防护 XSS：HTML/SVG 强制作为附件下载，仅纯位图允许内联预览
        safe_inline = kind == "image" and real_file.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp"}
        headers = (
            {"Cache-Control": "no-cache"}
            if safe_inline
            else {"Content-Disposition": f'attachment; filename="{real_file.name}"'}
        )
        return FileResponse(str(real_file), media_type=mime, headers=headers)

    size_bytes = real_file.stat().st_size
    raw_bytes = real_file.read_bytes()[:_MAX_PREVIEW_BYTES]
    truncated = size_bytes > _MAX_PREVIEW_BYTES

    if kind == "image":
        return {
            "ok": True,
            "path": clean_rel,
            "kind": "image",
            "mime": mime,
            "size_bytes": size_bytes,
            "raw_url": f"/api/hub/tasks/{task_id}/workspace/file?path={clean_rel}&raw=1",
            "content": "",
            "truncated": False,
        }

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        # 二进制文件展示前 512 字节十六进制与可见 ASCII 摘要
        hex_lines: list[str] = []
        sample = raw_bytes[:512]
        for off in range(0, len(sample), 16):
            chunk = sample[off : off + 16]
            hx = " ".join(f"{b:02x}" for b in chunk)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            hex_lines.append(f"{off:04x}  {hx:<47}  {asc}")
        text = "\n".join(hex_lines)
        kind = "binary"

    return {
        "ok": True,
        "path": clean_rel,
        "kind": kind,
        "mime": mime,
        "size_bytes": size_bytes,
        "raw_url": f"/api/hub/tasks/{task_id}/workspace/file?path={clean_rel}&raw=1",
        "content": text,
        "truncated": truncated,
    }


# ══════════════════════════════════════════════════════════════════════════════
# 4. 漏洞四级血缘溯源链（Lineage）与零 LLM 确定性回归重放
# ══════════════════════════════════════════════════════════════════════════════

def _lookup_traffic_for_finding(
    task_id: str,
    target_url: str,
    host: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = str(db_path or DB_PATH)
    baseline_pkt: dict[str, Any] | None = None
    proof_pkt: dict[str, Any] | None = None
    supporting_count = 0
    try:
        conn = _gateway_connect(target_db, timeout=4.0)
        conn.row_factory = sqlite3.Row
        try:
            tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "fusion_traffic" in tables and task_id:
                rows = conn.execute(
                    """
                    SELECT id, role, method, url, status_code, request_head, response_head, body, notes, created_at
                    FROM fusion_traffic
                    WHERE task_id = ?
                    ORDER BY created_at DESC
                    LIMIT 120
                    """,
                    (task_id,),
                ).fetchall()
                for r in rows:
                    u = str(r["url"] or "")
                    if host and host not in u and target_url and u != target_url:
                        continue
                    supporting_count += 1
                    role = str(r["role"] or "")
                    pkt = {
                        "id": str(r["id"]),
                        "role": role,
                        "method": str(r["method"] or "GET"),
                        "url": u,
                        "status_code": int(r["status_code"] or 0),
                        "request_head": str(r["request_head"] or "")[:2000],
                        "response_head": str(r["response_head"] or "")[:2000],
                        "body_excerpt": str(r["body"] or "")[:2000],
                        "notes": str(r["notes"] or ""),
                        "created_at": str(r["created_at"] or ""),
                    }
                    if role == "baseline" and baseline_pkt is None:
                        baseline_pkt = pkt
                    elif role in ("proof", "verification") and proof_pkt is None:
                        proof_pkt = pkt
                    elif proof_pkt is None and target_url and u.startswith(target_url[:60]):
                        proof_pkt = pkt
        finally:
            conn.close()
    except Exception:
        pass
    return {
        "baseline": baseline_pkt,
        "proof": proof_pkt,
        "supporting_count": supporting_count,
    }


def _sync_and_read_regression_sync(finding_id: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    target_db = ensure_regression_schema(db_path)
    sync_regressions_from_findings(finding_id=finding_id, limit=5, db_path=target_db)
    conn = _gateway_connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM finding_regressions WHERE finding_id = ? LIMIT 1",
            (finding_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": str(row["id"]),
            "finding_id": str(row["finding_id"]),
            "assertion_strategy": str(row["assertion_strategy"] or "status"),
            "assertion_spec": json.loads(row["assertion_spec"] or "{}"),
            "baseline_request": json.loads(row["baseline_request"] or "{}"),
            "proof_request": json.loads(row["proof_request"] or "{}"),
            "last_status": str(row["last_status"] or "untested"),
            "last_status_label": str(row["last_status_label"] or "待重放"),
            "last_replayed_at": str(row["last_replayed_at"] or ""),
            "replay_count": int(row["replay_count"] or 0),
            "history": json.loads(row["history_json"] or "[]"),
        }
    finally:
        conn.close()


@router.get("/findings/{finding_id}/lineage")
async def api_get_finding_lineage(
    finding_id: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    _require_non_observer(request)
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")

    task = await session.get(Task, finding.task_id) if finding.task_id else None
    target = await session.get(Target, finding.target_id) if finding.target_id else None
    review = (
        await session.execute(select(Review).where(Review.finding_id == finding_id))
    ).scalar_one_or_none()

    host = (
        (target.host if target else "")
        or normalize_host(finding.target_url or "")
        or ""
    )

    # 匹配触发该漏洞的探索意图（按同任务 + 同 Host / 漏洞类型关联）
    matched_intent: ExplorationIntent | None = None
    if finding.task_id:
        it_rows = (
            await session.execute(
                select(ExplorationIntent)
                .where(ExplorationIntent.task_id == finding.task_id)
                .order_by(ExplorationIntent.priority.desc(), ExplorationIntent.updated_at.desc())
                .limit(50)
            )
        ).scalars().all()
        host_matched = [it for it in it_rows if host and it.host and host in it.host]
        candidates = host_matched or it_rows
        if candidates:
            # 优先选择触发该漏洞之前的非人工追加探索意图
            prior = [
                it
                for it in candidates
                if it.anchor_finding_id == finding.id
                or (
                    it.dimension not in ("custom_steer", "human_priority")
                    and (not finding.created_at or not it.created_at or it.created_at <= finding.created_at)
                )
            ]
            matched_intent = prior[0] if prior else candidates[0]

    # 提取关联 Worker 的关键工具取证步骤与思考摘要
    tool_calls: list[dict[str, Any]] = []
    thought_summary = ""
    worker_rounds = 0
    if finding.task_id and finding.target_id:
        ev_rows = (
            await session.execute(
                select(TaskEvent)
                .where(TaskEvent.task_id == finding.task_id, TaskEvent.agent == "worker")
                .order_by(TaskEvent.id.desc())
                .limit(500)
            )
        ).scalars().all()
        target_evs: list[TaskEvent] = []
        for ev in ev_rows:
            pl = ev.payload if isinstance(ev.payload, dict) else {}
            if str(pl.get("target_id") or "") == finding.target_id:
                target_evs.append(ev)
        target_evs.reverse()
        for ev in target_evs:
            pl = ev.payload if isinstance(ev.payload, dict) else {}
            if pl.get("round"):
                try:
                    worker_rounds = max(worker_rounds, int(pl["round"]))
                except Exception:
                    pass
            if ev.kind in ("worker_thought", "worker_reflect") and not thought_summary:
                thought_summary = str(pl.get("text") or ev.message or "")[:280]
            if str(ev.kind or "").startswith("tool_") or ev.kind == "finding_submitted":
                tool_calls.append({
                    "kind": str(ev.kind),
                    "tool_name": str(pl.get("tool") or str(ev.kind).replace("tool_", "")),
                    "summary": str(ev.message or "")[:200],
                    "command_or_url": str(pl.get("url") or pl.get("command") or "")[:240],
                    "ts": to_cst_iso(ev.ts),
                })

    traffic_info, reg_dto = await asyncio.gather(
        asyncio.to_thread(_lookup_traffic_for_finding, finding.task_id or "", finding.target_url or "", host),
        asyncio.to_thread(_sync_and_read_regression_sync, finding.id),
    )

    # 若未开启 traffic_ledger，用漏洞本身携带的 raw_request / raw_response 作为 Proof 报文兜底
    if traffic_info["proof"] is None and (finding.raw_request or finding.raw_response or finding.poc_http):
        traffic_info["proof"] = {
            "id": f"inline_{finding.id[:8]}",
            "role": "proof",
            "method": "HTTP",
            "url": finding.target_url or "",
            "status_code": 200,
            "request_head": (finding.raw_request or finding.poc_http or "")[:3000],
            "response_head": "",
            "body_excerpt": (finding.raw_response or "")[:3000],
            "notes": "来自漏洞提交原始实证报文",
            "created_at": to_cst_iso(finding.created_at),
        }

    eff_sev = (review.user_severity or review.severity_final) if review else finding.severity_claimed

    return {
        "ok": True,
        "finding": {
            "id": finding.id,
            "task_id": finding.task_id or "",
            "target_id": finding.target_id or "",
            "title": finding.title or "",
            "vuln_type": finding.vuln_type or "",
            "severity": eff_sev or "中危",
            "target_url": finding.target_url or "",
            "created_at": to_cst_iso(finding.created_at),
        },
        "asset": {
            "host": host,
            "root_domain": root_domain(host) if host else "",
            "url": (target.url if target else finding.target_url) or "",
            "ip": (target.ip if target else "") or "",
            "title": (target.title if target else "") or "",
            "org": (target.school or target.org if target else finding.owner) or "",
            "fingerprints": list((getattr(target, "fingerprints", None) or []) if target else []),
        },
        "intent_session": {
            "task_id": finding.task_id or "",
            "task_name": (task.name if task else "") or "",
            "target_id": finding.target_id or "",
            "session_key": f"worker:{finding.target_id}" if finding.target_id else "planner",
            "intent_id": matched_intent.id if matched_intent else "",
            "dimension": matched_intent.dimension if matched_intent else (finding.vuln_type or "autonomous_hunt"),
            "intent_title": matched_intent.title if matched_intent else f"针对 {host or '目标'} 的漏洞验证",
            "hypothesis": matched_intent.hypothesis if matched_intent else "",
            "intent_status": matched_intent.state if matched_intent else "done",
            "llm_model": getattr(finding, "llm_model", "") or (resolve_llm_config(task).model if task else ""),
            "worker_rounds": worker_rounds,
            "thought_summary": thought_summary,
        },
        "tool_calls": tool_calls[-12:],
        "traffic": traffic_info,
        "regression": reg_dto,
    }


@router.post("/findings/{finding_id}/replay")
async def api_replay_finding_lineage(
    finding_id: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    _require_writable(request)
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")

    def _run_sync() -> dict[str, Any]:
        reg = _sync_and_read_regression_sync(finding_id)
        if reg is None:
            return {"ok": False, "error": "无法从当前漏洞提取可重放的 HTTP 请求规格"}
        res = replay_finding_regression(reg["id"])
        updated_reg = _sync_and_read_regression_sync(finding_id)
        return {
            "ok": bool(res.get("ok", True)),
            "replay": res,
            "regression": updated_reg,
        }

    result = await asyncio.to_thread(_run_sync)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error") or "确定性重放失败")
    return result
