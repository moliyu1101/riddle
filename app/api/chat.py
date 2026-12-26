"""独立多轮对话模块 API：按 Agent 角色分组、多轮活动流水、@实体引用、附件分析、旁路提问（/btw）与只读工具协同。"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import and_, delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    ChatActivity,
    ChatConversation,
    Finding,
    Intel,
    Review,
    Target,
    Task,
    to_cst_iso,
)
from app.db.session import DB_PATH, SessionLocal, get_session
from app.llm.client import LLMClient, LLMError
from app.llm.usage import clear_usage, usage_snapshot
from app.settings_service import (
    public_settings_view,
    refresh_cache,
    resolve_llm_providers,
    resolve_llm_runtime_mode,
)

logger = logging.getLogger("riddle.chat")

router = APIRouter(prefix="/api/chat", tags=["chat"])

# ── 运行态并发与取消管理 ──────────────────────────────────────
_CHAT_STATE_LOCK = threading.Lock()
_CHAT_BUSY: set[str] = set()
_CHAT_CANCEL_EVENTS: dict[str, threading.Event] = {}
_CHAT_TASKS: dict[str, asyncio.Task] = {}

_MAX_TITLE_LEN = 120
_MAX_BATCH_DELETE = 100
_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
_MAX_TOOL_ROUNDS = 6
_CHAT_UPLOADS_ROOT = Path(DB_PATH).resolve().parent / "chat_uploads"

# ── Riddle 1.0 唯一无角色 Super-Agent 定义 ───────────────────────
LEGACY_CHAT_AGENT_KEYS = frozenset(
    {"commander", "assistant", "analyst", "recon", "code_audit", "ops"}
)

CHAT_AGENTS: list[dict[str, str]] = [
    {
        "key": "superagent",
        "name": "Riddle 1.0 Super-Agent",
        "description": "唯一常驻无角色总控：承接目标/Mandate 发起、蜂群调度、实时介入、代码审计、漏洞复核与测绘侦察。",
        "system_prompt": (
            "你是知蠹 Riddle 1.0 的唯一常驻无角色 Super-Agent（Super-Agent × Swarm 总控）。\n"
            "原则：\n"
            "1. 不再区分预设专家角色，你同时具备任务发起/配置、Mandate 边界设定、实时蜂群介入、空间测绘、代码审计与证据复核全能力；\n"
            "2. 人类只需提供目标与 Mandate 红线（禁止项/预算/作用域），其余自主决策并静默推进；\n"
            "3. 优先通过真实工具读取状态与执行动作：`set_task_mandate`、`get_attention_inbox`、`create_and_configure_task`、`update_task_config`、`control_task_lifecycle`、`get_task_live_status`、`inject_task_directive`、`enqueue_exploration_intent`、`decide_task_approval`；\n"
            "4. 严禁编造任务 ID、进度或漏洞结果；仅在授权边界审批、硬阻塞或高置信已实证成果就绪时打扰人类。"
        ),
    },
]
_CHAT_AGENTS_MAP = {item["key"]: item for item in CHAT_AGENTS}


def _normalize_agent_key(raw_key: str | None) -> str:
    k = str(raw_key or "").strip().lower()
    if not k or k in LEGACY_CHAT_AGENT_KEYS or k == "superagent":
        return "superagent"
    return k

# ── 只读工具声明（供对话 Agent 按需调用）─────────────────────
CHAT_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "set_task_mandate",
            "description": "为指定任务设定或更新 Riddle 1.0 Mandate 授权边界（目标、作用域域名、禁止动作、蜂群并发/裂变深度/Token 预算）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 ID"},
                    "goal": {"type": "string", "description": "评估目标"},
                    "scope_hosts": {"type": "array", "items": {"type": "string"}, "description": "授权域名/IP 列表"},
                    "forbidden_actions": {"type": "array", "items": {"type": "string"}, "description": "禁止动作关键字"},
                    "max_active_bees": {"type": "integer", "description": "蜂群最大并发工蜂数"},
                    "max_fission_depth": {"type": "integer", "description": "最大裂变深度"},
                    "max_token_budget": {"type": "integer", "description": "任务级 Token 预算上限"},
                },
                "required": ["task_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_attention_inbox",
            "description": "读取 Riddle 1.0 Attention Inbox（待审批边界项、受阻任务与已独立复核可交付漏洞）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "可选任务 ID 过滤"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_riddle_findings",
            "description": "在知蠹 Riddle 漏洞库中按关键字检索已落盘漏洞（标题、类型、目标 URL、归属）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "检索关键字，留空返回最新漏洞"},
                    "limit": {"type": "integer", "description": "返回条数上限（1-20），默认 10"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_riddle_finding",
            "description": "按漏洞 ID 读取单条漏洞的完整详情、PoC 摘要与审核结论。",
            "parameters": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string", "description": "漏洞 ID"},
                },
                "required": ["finding_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_riddle_tasks",
            "description": "列出知蠹 Riddle 的挖掘任务概览（状态、测绘引擎、查询语法、并发与 SRC 模式）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "description": "按状态过滤（running/paused/stopped/created），留空返回全部"},
                    "limit": {"type": "integer", "description": "返回条数上限（1-20），默认 10"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_riddle_targets",
            "description": "检索平台资产目标（URL、Host、标题、高校归属、扫描状态与失败原因）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "域名、标题或学校关键字"},
                    "task_id": {"type": "string", "description": "可选，限定所属任务 ID"},
                    "limit": {"type": "integer", "description": "返回条数上限（1-20），默认 10"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_riddle_intel",
            "description": "检索全局情报库（指纹打法、有效端点、目标画像、验证凭证摘要）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "匹配键或摘要关键字"},
                    "kind": {"type": "string", "description": "可选：fingerprint / endpoint / profile / cred"},
                    "limit": {"type": "integer", "description": "返回条数上限（1-20），默认 10"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_chat_attachment",
            "description": "读取当前会话中用户已上传附件的文本内容（最多读取前 16KB）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string", "description": "附件文件名或相对路径"},
                },
                "required": ["filename"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_skill",
            "description": "按需读取平台技能包（Skill Package）的 SKILL.md 或 references/、scripts/ 子文件。",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_name": {"type": "string", "description": "技能包名称"},
                    "file_path": {"type": "string", "default": "SKILL.md", "description": "相对路径，默认 SKILL.md"},
                },
                "required": ["skill_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_and_configure_task",
            "description": "真实创建并配置一个挖掘任务（写入目标/测绘语句/轨道/护栏/并发），可选择立即启动。",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "任务名称"},
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "手动目标 URL 或域名列表"},
                    "fofa_query": {"type": "string", "description": "可选空间测绘语法"},
                    "engine": {"type": "string", "description": "测绘引擎：fofa/quake/hunter/zoomeye/shodan/censys"},
                    "src_type": {"type": "string", "description": "edusrc 或 enterprise"},
                    "track_mode": {"type": "string", "description": "src_sweep / deep_pentest / hybrid"},
                    "guard_ops": {"type": "array", "items": {"type": "string"}, "description": "高危操作禁止项清单"},
                    "max_concurrency": {"type": "integer", "description": "并发上限（默认 3）"},
                    "auto_start": {"type": "boolean", "description": "创建后是否立即启动任务"},
                },
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_task_config",
            "description": "更新已有真实任务的配置、并发、轨道、护栏或追加新目标。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 ID"},
                    "add_targets": {"type": "array", "items": {"type": "string"}, "description": "追加目标 URL/域名"},
                    "track_mode": {"type": "string", "description": "src_sweep / deep_pentest / hybrid"},
                    "guard_ops": {"type": "array", "items": {"type": "string"}, "description": "高危禁止操作列表"},
                    "max_concurrency": {"type": "integer", "description": "并发上限"},
                    "deepen_cap": {"type": "integer", "description": "单目标深挖上限"},
                },
                "required": ["task_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "control_task_lifecycle",
            "description": "启动、暂停或停止真实挖掘任务。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 ID"},
                    "action": {"type": "string", "enum": ["start", "pause", "stop"], "description": "生命周期动作"},
                },
                "required": ["task_id", "action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_task_live_status",
            "description": "读取任务实时运行状态：在跑 Worker、目标统计、探索意图覆盖度、最新漏洞与待审批队列。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 ID"},
                },
                "required": ["task_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inject_task_directive",
            "description": "向任务中正在运行的 Worker 实时注入人工介入指令（不指定 target_id 则广播给全部在跑 Worker）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 ID"},
                    "directive": {"type": "string", "description": "注入指令内容"},
                    "target_id": {"type": "string", "description": "可选：指定单个目标 ID"},
                },
                "required": ["task_id", "directive"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "enqueue_exploration_intent",
            "description": "向任务纵深前沿队列注入一条高优探索意图并自动唤醒 Planner。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 ID"},
                    "target_url": {"type": "string", "description": "目标 URL"},
                    "title": {"type": "string", "description": "探索意图标题"},
                    "dimension": {"type": "string", "description": "评估维度，如 auth_idor/injection_rce/business_logic"},
                    "hypothesis": {"type": "string", "description": "假设描述"},
                    "directive": {"type": "string", "description": "具体执行指令"},
                    "priority": {"type": "number", "description": "优先级（默认 190）"},
                },
                "required": ["task_id", "target_url", "title"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "decide_task_approval",
            "description": "批准或拒绝任务挂起的高危命令拦截（intercept）或内网侦察审批（internal_recon）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "enum": ["intercept", "internal_recon"]},
                    "item_id": {"type": "string", "description": "审批项 ID"},
                    "decision": {"type": "string", "enum": ["approve", "deny"]},
                    "note": {"type": "string", "description": "审批备注"},
                },
                "required": ["source", "item_id", "decision"],
            },
        },
    },
]

# ── Pydantic 请求模型 ─────────────────────────────────────────
class ConversationCreateRequest(BaseModel):
    agent_key: str = "assistant"
    title: str = ""
    model_override: str = ""


class ConversationPatchRequest(BaseModel):
    title: str | None = None
    pinned: bool | None = None
    model_override: str | None = None


class BatchDeleteRequest(BaseModel):
    ids: list[str] = Field(default_factory=list)


class ChatAttachmentItem(BaseModel):
    name: str
    path: str
    size: int = 0
    content_type: str = ""


class SendMessageRequest(BaseModel):
    message: str = ""
    attachments: list[ChatAttachmentItem] = Field(default_factory=list)
    task_id: str = ""


class SideQuestionRequest(BaseModel):
    question: str = ""


# ── 工具与 DTO 辅助函数 ───────────────────────────────────────
def _is_busy(conv_id: str) -> bool:
    with _CHAT_STATE_LOCK:
        return conv_id in _CHAT_BUSY


def is_conversation_busy(conv_id: str) -> bool:
    """Thread-safe public read-only check for active chat generation."""
    return _is_busy(conv_id)


def _cancel_conversation(conv_id: str) -> bool:
    with _CHAT_STATE_LOCK:
        ev = _CHAT_CANCEL_EVENTS.get(conv_id)
        if ev is not None:
            ev.set()
            return True
    return False


def _sanitize_filename(name: str) -> str:
    base = os.path.basename((name or "upload.txt").replace("\\", "/")).strip()
    cleaned = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+", "_", base).strip("._")
    if not cleaned:
        cleaned = "upload.txt"
    return cleaned[:100]


def _conv_upload_dir(conv_id: str) -> Path:
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", conv_id)
    return _CHAT_UPLOADS_ROOT / safe_id


def _safe_read_attachment(conv_id: str, rel_or_name: str, max_chars: int = 16000) -> str:
    base_dir = _conv_upload_dir(conv_id).resolve()
    if not base_dir.exists():
        return "当前会话暂无已上传附件。"
    candidate_name = os.path.basename((rel_or_name or "").replace("\\", "/"))
    if not candidate_name:
        return "附件文件名不能为空。"
    target = (base_dir / candidate_name).resolve()
    try:
        target.relative_to(base_dir)
    except ValueError:
        return "非法附件路径。"
    if not target.is_file():
        # 按原文件名后缀模糊匹配（上传时可能带短前缀）
        matches = [p for p in base_dir.iterdir() if p.is_file() and p.name.endswith(candidate_name)]
        if not matches:
            return f"未找到附件：{candidate_name}"
        target = matches[0]
    raw = target.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("gb18030", errors="replace")
    if len(text) > max_chars:
        return text[:max_chars] + f"\n\n...[已截断，总字符数 {len(text)}]"
    return text


def _activity_dto(a: ChatActivity, *, include_detail: bool = True) -> dict[str, Any]:
    detail_text = a.detail or ""
    has_detail = bool(detail_text)
    if not include_detail and len(detail_text) > 1200:
        detail_preview = detail_text[:1200] + "\n...[展开查看完整内容]"
    else:
        detail_preview = detail_text
    return {
        "id": a.id,
        "conversation_id": a.conversation_id,
        "kind": a.kind,
        "text": a.text or "",
        "detail": detail_preview,
        "has_more_detail": has_detail and not include_detail and len(detail_text) > 1200,
        "tool_name": a.tool_name or "",
        "attachments": a.attachments or [],
        "meta": a.meta or {},
        "input_tokens": int(a.input_tokens or 0),
        "output_tokens": int(a.output_tokens or 0),
        "created_at": to_cst_iso(a.created_at),
    }


def _conv_dto(
    c: ChatConversation,
    *,
    running: bool = False,
    message_count: int = 0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    last_preview: str = "",
    pending_input_count: int = 0,
    latest_activity_id: int = 0,
) -> dict[str, Any]:
    agent_key = _normalize_agent_key(c.agent_key)
    agent_info = _CHAT_AGENTS_MAP.get(agent_key) or CHAT_AGENTS[0]
    return {
        "id": c.id,
        "agent_key": agent_key,
        "agent_name": agent_info["name"],
        "title": c.title or "新对话",
        "model_override": c.model_override or "",
        "task_id": str(getattr(c, "task_id", "") or ""),
        "purpose": str(getattr(c, "purpose", "general") or "general"),
        "pending_input_count": int(pending_input_count or 0),
        "latest_activity_id": int(latest_activity_id or 0),
        "pinned": bool(c.pinned),
        "pinned_at": to_cst_iso(c.pinned_at),
        "running": running,
        "message_count": message_count,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "last_preview": last_preview,
        "created_at": to_cst_iso(c.created_at),
        "updated_at": to_cst_iso(c.updated_at),
    }


def _available_model_options() -> list[dict[str, str]]:
    """收集当前全局设置中可用模型选项（供对话模型覆盖下拉框）。"""
    pub = public_settings_view()
    llm_pub = pub.get("llm") or {}
    seen: set[str] = set()
    options: list[dict[str, str]] = []

    def _add(model_name: str, label: str = ""):
        m = str(model_name or "").strip()
        if not m or m in seen:
            return
        seen.add(m)
        options.append({"model": m, "label": label or m})

    if llm_pub.get("api_key_set"):
        _add(llm_pub.get("model", ""), f"{llm_pub.get('model', '')} (默认)")
        for m in llm_pub.get("models") or []:
            _add(m)
    for p in llm_pub.get("providers") or []:
        if p.get("enabled", True) and p.get("api_key_set"):
            pname = str(p.get("name") or "").strip()
            m = str(p.get("model") or "").strip()
            _add(m, f"{m} · {pname}" if pname else m)
    return options


def _build_chat_llm_client(model_override: str = "", usage_key: str | None = None) -> LLMClient | None:
    providers = resolve_llm_providers(None)
    if not providers:
        return None
    chosen = [dict(p) for p in providers]
    override = (model_override or "").strip()
    if override:
        exact = [p for p in chosen if str(p.get("model") or "").strip() == override]
        rest = [p for p in chosen if str(p.get("model") or "").strip() != override]
        if exact:
            chosen = exact + rest
        else:
            # 将首选端点模型替换为覆盖模型（同端点多模型）
            first = dict(chosen[0])
            first["model"] = override
            chosen = [first] + chosen
    pool_mode = resolve_llm_runtime_mode(None) == "pool" or len(chosen) > 1
    try:
        return LLMClient(providers=chosen, pool_mode=pool_mode, usage_key=usage_key)
    except Exception as exc:
        logger.warning("build chat llm client failed: %s", exc)
        return None


# ── @ 实体引用解析 ────────────────────────────────────────────
_MENTION_RE = re.compile(r"@\[(漏洞|任务|目标|情报)#([A-Za-z0-9_-]+)(?: ([^\]\r\n]*))?\]")
_MENTION_KIND_MAP = {
    "漏洞": "finding",
    "任务": "task",
    "目标": "target",
    "情报": "intel",
}


async def _resolve_mentions_context(session: AsyncSession, text: str) -> tuple[str, list[dict[str, str]]]:
    matches = list(_MENTION_RE.finditer(text or ""))
    if not matches:
        return "", []
    seen: set[tuple[str, str]] = set()
    resolved_meta: list[dict[str, str]] = []
    blocks: list[str] = []

    for m in matches[:10]:
        cn_kind, raw_id, label = m.group(1), m.group(2), (m.group(3) or "").strip()
        kind = _MENTION_KIND_MAP.get(cn_kind, "")
        if not kind or (kind, raw_id) in seen:
            continue
        seen.add((kind, raw_id))

        if kind == "finding":
            f = await session.get(Finding, raw_id)
            if f:
                r = (await session.execute(select(Review).where(Review.finding_id == f.id))).scalar_one_or_none()
                sev = (r.user_severity or r.severity_final) if r else f.severity_claimed
                blocks.append(
                    f"[引用漏洞 #{f.id}]\n"
                    f"- 标题: {f.title}\n- 类型: {f.vuln_type}\n- 等级: {sev}\n- 目标: {f.target_url}\n"
                    f"- 归属: {f.owner}\n- 描述: {(f.description or '')[:600]}\n"
                    f"- PoC 摘要: {(f.poc or '')[:600]}"
                )
                resolved_meta.append({"kind": "finding", "id": f.id, "label": f.title[:60]})
        elif kind == "task":
            t = await session.get(Task, raw_id)
            if t:
                blocks.append(
                    f"[引用任务 #{t.id}]\n"
                    f"- 名称: {t.name}\n- 状态: {t.status}\n- 模式: {t.src_type}\n- 引擎: {t.engine or 'fofa'}\n"
                    f"- 测绘语法: {t.fofa_query or '(无)'}\n- 并发: {t.concurrency}"
                )
                resolved_meta.append({"kind": "task", "id": t.id, "label": t.name[:60]})
        elif kind == "target":
            tg = await session.get(Target, raw_id)
            if tg:
                blocks.append(
                    f"[引用目标 #{tg.id}]\n"
                    f"- URL: {tg.url}\n- Host: {tg.host}\n- 标题: {tg.title}\n- 归属学校: {tg.school or tg.org}\n"
                    f"- 状态: {tg.status} ({tg.verdict})\n- 备注/死因: {tg.dead_reason or tg.last_error or '-'}"
                )
                resolved_meta.append({"kind": "target", "id": tg.id, "label": (tg.host or tg.url)[:60]})
        elif kind == "intel":
            it = await session.get(Intel, raw_id)
            if it:
                blocks.append(
                    f"[引用情报 #{it.id}]\n"
                    f"- 分类: {it.kind}\n- 匹配键: {it.match_key}\n- 可信度: {it.confidence}\n"
                    f"- 摘要: {it.summary}\n- 命中次数: {it.hit_count}"
                )
                resolved_meta.append({"kind": "intel", "id": it.id, "label": (it.summary or it.match_key)[:60]})
        else:
            if label:
                resolved_meta.append({"kind": kind, "id": raw_id, "label": label})

    if not blocks:
        return "", resolved_meta
    return "【用户 @引用的平台实体上下文】\n" + "\n\n".join(blocks), resolved_meta


# ── 只读工具执行器 ────────────────────────────────────────────
async def _execute_chat_tool(conv_id: str, tool_name: str, args: dict[str, Any]) -> str:
    limit = max(1, min(int(args.get("limit") or 10), 20))
    query = str(args.get("query") or "").strip()

    if tool_name == "set_task_mandate":
        from app.rbac_audit import record_audit_event
        from app.superagent.mandate import upsert_mandate

        tid = str(args.get("task_id") or "").strip()
        if not tid:
            return "缺少 task_id"
        saved = upsert_mandate(
            tid,
            goal=str(args.get("goal") or ""),
            scope_hosts=list(args.get("scope_hosts") or []),
            forbidden_actions=list(args.get("forbidden_actions") or []),
            max_active_bees=int(args.get("max_active_bees") or 6),
            max_fission_depth=int(args.get("max_fission_depth") if args.get("max_fission_depth") is not None else 3),
            max_token_budget=int(args.get("max_token_budget") or 500000),
        )
        record_audit_event("chat.mandate.set", actor="superagent", resource_type="task", resource_id=tid, detail={"mandate_id": saved.id})
        return json.dumps({"ok": True, "mandate": saved.to_dict()}, ensure_ascii=False)

    if tool_name == "get_attention_inbox":
        from app.superagent.inbox import build_attention_inbox

        return json.dumps(build_attention_inbox(task_id=str(args.get("task_id") or "") or None), ensure_ascii=False)

    if tool_name == "read_chat_attachment":
        return _safe_read_attachment(conv_id, str(args.get("filename") or ""))

    if tool_name == "read_skill":
        from app.fusion.skill_packages import read_skill_file

        res = read_skill_file(
            str(args.get("skill_name") or ""),
            str(args.get("file_path") or "SKILL.md"),
            record_telemetry=True,
            agent_key="assistant",
        )
        return str(res.get("content") or res.get("error") or "")

    async with SessionLocal() as session:
        if tool_name == "search_riddle_findings":
            stmt = (
                select(Finding, Review)
                .outerjoin(Review, Review.finding_id == Finding.id)
                .where(Finding.status != "superseded")
            )
            if query:
                like = f"%{query}%"
                stmt = stmt.where(
                    or_(
                        Finding.title.ilike(like),
                        Finding.vuln_type.ilike(like),
                        Finding.target_url.ilike(like),
                        Finding.owner.ilike(like),
                    )
                )
            rows = (await session.execute(stmt.order_by(desc(Finding.created_at)).limit(limit))).all()
            if not rows:
                return "未检索到匹配的漏洞记录。"
            out = []
            for f, r in rows:
                sev = (r.user_severity or r.severity_final) if r else f.severity_claimed
                ustatus = r.user_status if r else f.status
                out.append({
                    "id": f.id,
                    "title": f.title,
                    "vuln_type": f.vuln_type,
                    "severity": sev,
                    "status": ustatus,
                    "target_url": f.target_url,
                    "owner": f.owner,
                })
            return json.dumps(out, ensure_ascii=False, indent=2)

        if tool_name == "get_riddle_finding":
            fid = str(args.get("finding_id") or "").strip()
            f = await session.get(Finding, fid)
            if not f:
                return f"未找到 ID 为 {fid} 的漏洞记录。"
            r = (await session.execute(select(Review).where(Review.finding_id == f.id))).scalar_one_or_none()
            data = {
                "id": f.id,
                "task_id": f.task_id,
                "title": f.title,
                "vuln_type": f.vuln_type,
                "severity": (r.user_severity or r.severity_final) if r else f.severity_claimed,
                "target_url": f.target_url,
                "owner": f.owner,
                "description": (f.description or "")[:1500],
                "poc": (f.poc or "")[:1500],
                "review": {
                    "verdict": r.verdict,
                    "confidence": r.confidence,
                    "score": r.score,
                    "user_status": r.user_status,
                    "submitted": r.submitted,
                    "notes": r.reviewer_notes[:500],
                } if r else None,
            }
            return json.dumps(data, ensure_ascii=False, indent=2)

        if tool_name == "list_riddle_tasks":
            status_filter = str(args.get("status") or "").strip()
            stmt = select(Task)
            if status_filter and status_filter != "all":
                stmt = stmt.where(Task.status == status_filter)
            rows = (await session.execute(stmt.order_by(desc(Task.updated_at)).limit(limit))).scalars().all()
            if not rows:
                return "当前暂无符合条件的挖掘任务。"
            return json.dumps(
                [
                    {
                        "id": t.id,
                        "name": t.name,
                        "status": t.status,
                        "src_type": t.src_type,
                        "engine": t.engine or "fofa",
                        "fofa_query": t.fofa_query,
                        "concurrency": t.concurrency,
                        "updated_at": to_cst_iso(t.updated_at),
                    }
                    for t in rows
                ],
                ensure_ascii=False,
                indent=2,
            )

        if tool_name == "search_riddle_targets":
            stmt = select(Target)
            tid = str(args.get("task_id") or "").strip()
            if tid:
                stmt = stmt.where(Target.task_id == tid)
            if query:
                like = f"%{query}%"
                stmt = stmt.where(
                    or_(
                        Target.url.ilike(like),
                        Target.host.ilike(like),
                        Target.title.ilike(like),
                        Target.school.ilike(like),
                    )
                )
            rows = (await session.execute(stmt.order_by(desc(Target.priority_score)).limit(limit))).scalars().all()
            if not rows:
                return "未检索到匹配的目标资产。"
            return json.dumps(
                [
                    {
                        "id": tg.id,
                        "task_id": tg.task_id,
                        "url": tg.url,
                        "host": tg.host,
                        "title": tg.title,
                        "school": tg.school,
                        "status": tg.status,
                        "verdict": tg.verdict,
                        "dead_reason": tg.dead_reason,
                    }
                    for tg in rows
                ],
                ensure_ascii=False,
                indent=2,
            )

        if tool_name == "search_riddle_intel":
            stmt = select(Intel)
            kind = str(args.get("kind") or "").strip()
            if kind:
                stmt = stmt.where(Intel.kind == kind)
            if query:
                like = f"%{query}%"
                stmt = stmt.where(or_(Intel.match_key.ilike(like), Intel.summary.ilike(like)))
            rows = (await session.execute(stmt.order_by(desc(Intel.hit_count), desc(Intel.last_seen)).limit(limit))).scalars().all()
            if not rows:
                return "未检索到匹配的全局情报。"
            return json.dumps(
                [
                    {
                        "id": it.id,
                        "kind": it.kind,
                        "match_key": it.match_key,
                        "summary": it.summary,
                        "confidence": it.confidence,
                        "hit_count": it.hit_count,
                    }
                    for it in rows
                ],
                ensure_ascii=False,
                indent=2,
            )

        # ── 作战指挥官真实执行工具（写入真实 DB / 操控真实 Orchestrator / 写入审计日志）──
        if tool_name == "create_and_configure_task":
            from urllib.parse import urlparse
            from app.orchestrator.manager import manager
            from app.rbac_audit import record_audit_event
            from app.tools.program_profile import normalize_track_mode

            name = str(args.get("name") or "").strip()[:120]
            if not name:
                return "创建失败：任务名称 name 不能为空。"
            raw_targets = args.get("targets") or []
            if isinstance(raw_targets, str):
                raw_targets = [x.strip() for x in re.split(r"[\r\n,;]+", raw_targets) if x.strip()]
            fofa_query = str(args.get("fofa_query") or "").strip()
            src_type = str(args.get("src_type") or "edusrc").strip().lower()
            if src_type not in ("edusrc", "enterprise"):
                src_type = "edusrc"
            track_mode = normalize_track_mode(str(args.get("track_mode") or "src_sweep"))
            guard_ops = [str(x).strip() for x in (args.get("guard_ops") or []) if str(x).strip()]
            max_conc = max(1, min(int(args.get("max_concurrency") or 3), 20))
            engine = str(args.get("engine") or "fofa").strip().lower()
            auto_start = bool(args.get("auto_start", False))

            task = Task(
                name=name,
                status="paused",
                target_source="both" if (raw_targets and fofa_query) else ("fofa" if fofa_query else "manual"),
                fofa_query=fofa_query,
                engine=engine,
                src_type=src_type,
                track_mode=track_mode,
                guard_ops=guard_ops,
                concurrency=max_conc,
                manual_targets=list(raw_targets[:200]),
            )
            session.add(task)
            await session.flush()

            added_targets = 0
            seen_hosts: set[str] = set()
            for raw in raw_targets[:200]:
                t_str = str(raw).strip()
                if not t_str:
                    continue
                if not t_str.startswith(("http://", "https://")):
                    t_str = f"https://{t_str}"
                host = (urlparse(t_str).netloc or t_str).lower()
                if not host or host in seen_hosts:
                    continue
                seen_hosts.add(host)
                session.add(
                    Target(
                        task_id=task.id,
                        host=host[:255],
                        url=t_str[:500],
                        source="manual",
                        status="queued",
                    )
                )
                added_targets += 1

            await session.commit()
            started_flag = False
            if auto_start:
                try:
                    task.status = "running"
                    await session.commit()
                    await manager.ensure_running(task.id)
                    started_flag = True
                except Exception as exc:
                    logger.warning("commander auto_start failed task=%s err=%s", task.id, exc)
            record_audit_event(
                "chat.task.create",
                actor="commander",
                resource_type="task",
                resource_id=task.id,
                detail={"name": name, "targets": added_targets, "auto_start": started_flag},
            )
            return json.dumps(
                {
                    "ok": True,
                    "task_id": task.id,
                    "name": task.name,
                    "status": task.status,
                    "track_mode": task.track_mode,
                    "src_type": task.src_type,
                    "targets_added": added_targets,
                    "auto_started": started_flag,
                    "detail_url": f"/function/tasks/detail?id={task.id}",
                },
                ensure_ascii=False,
                indent=2,
            )

        if tool_name == "update_task_config":
            from urllib.parse import urlparse
            from app.rbac_audit import record_audit_event
            from app.tools.program_profile import normalize_track_mode

            tid = str(args.get("task_id") or "").strip()
            task = await session.get(Task, tid)
            if not task:
                return f"未找到任务：{tid}"
            changed: list[str] = []
            if args.get("track_mode"):
                task.track_mode = normalize_track_mode(str(args["track_mode"]))
                changed.append("track_mode")
            if isinstance(args.get("guard_ops"), list):
                task.guard_ops = [str(x).strip() for x in args["guard_ops"] if str(x).strip()]
                changed.append("guard_ops")
            if args.get("max_concurrency") is not None:
                task.concurrency = max(1, min(int(args["max_concurrency"]), 20))
                changed.append("concurrency")
            if args.get("deepen_cap") is not None:
                task.deepen_cap = max(0, min(int(args["deepen_cap"]), 10))
                changed.append("deepen_cap")
            added = 0
            raw_add = args.get("add_targets") or []
            if raw_add:
                existing_hosts = {
                    str(h or "").lower()
                    for h in (await session.execute(select(Target.host).where(Target.task_id == tid))).scalars().all()
                }
                for raw in raw_add[:100]:
                    t_str = str(raw).strip()
                    if not t_str:
                        continue
                    if not t_str.startswith(("http://", "https://")):
                        t_str = f"https://{t_str}"
                    host = (urlparse(t_str).netloc or t_str).lower()
                    if host and host not in existing_hosts:
                        existing_hosts.add(host)
                        session.add(Target(task_id=tid, host=host[:255], url=t_str[:500], source="manual", status="queued"))
                        added += 1
                if added:
                    changed.append(f"add_targets(+{added})")
            await session.commit()
            record_audit_event("chat.task.update", actor="commander", resource_type="task", resource_id=tid, detail={"changed": changed})
            return json.dumps({"ok": True, "task_id": tid, "changed": changed, "targets_added": added}, ensure_ascii=False, indent=2)

        if tool_name == "control_task_lifecycle":
            from app.orchestrator.manager import manager
            from app.rbac_audit import record_audit_event

            tid = str(args.get("task_id") or "").strip()
            action = str(args.get("action") or "").strip().lower()
            task = await session.get(Task, tid)
            if not task:
                return f"未找到任务：{tid}"
            if action == "start":
                task.status = "running"
                await session.commit()
                await manager.ensure_running(tid)
            elif action == "pause":
                task.status = "paused"
                await session.commit()
                await manager.pause(tid)
            elif action == "stop":
                task.status = "stopped"
                await session.commit()
                await manager.stop(tid)
            else:
                return f"不支持的动作：{action}"
            record_audit_event(f"chat.task.{action}", actor="commander", resource_type="task", resource_id=tid)
            return json.dumps({"ok": True, "task_id": tid, "action": action, "status": task.status}, ensure_ascii=False)

        if tool_name == "get_task_live_status":
            from app.agents.planner import compute_coverage_matrix
            from app.db.models import ExplorationIntent
            from app.fusion import intercept
            from app.orchestrator.manager import manager
            from app.tools import internal_recon

            tid = str(args.get("task_id") or "").strip()
            task = await session.get(Task, tid)
            if not task:
                return f"未找到任务：{tid}"
            tgts = (await session.execute(select(Target).where(Target.task_id == tid))).scalars().all()
            intents = (await session.execute(select(ExplorationIntent).where(ExplorationIntent.task_id == tid))).scalars().all()
            fnds = (await session.execute(select(Finding).where(Finding.task_id == tid, Finding.status != "superseded").order_by(desc(Finding.created_at)).limit(15))).scalars().all()
            runner = manager.get_runner(tid)
            live = runner.live_workers() if runner is not None else []
            cov = compute_coverage_matrix(list(intents), list(fnds), hosts=[t.host or t.url for t in tgts])
            ic_pending = intercept.list_intercepts(task_id=tid, status="pending")
            rec_pending = [r for r in internal_recon.list_internal_recon_approvals(status="pending") if not r.get("task_id") or r.get("task_id") == tid]
            status_counts: dict[str, int] = {}
            for tg in tgts:
                status_counts[tg.status] = status_counts.get(tg.status, 0) + 1
            return json.dumps(
                {
                    "task_id": tid,
                    "name": task.name,
                    "status": task.status,
                    "track_mode": task.track_mode,
                    "target_counts": status_counts,
                    "live_workers": [{"target_id": w.get("target_id"), "host": w.get("host"), "round": w.get("round"), "action": w.get("action")} for w in live],
                    "coverage_ratio": cov.get("coverage_ratio"),
                    "intents_total": len(intents),
                    "recent_findings": [{"id": f.id, "title": f.title, "severity": f.severity_claimed, "url": f.target_url} for f in fnds[:8]],
                    "pending_approvals": {"intercept": ic_pending, "internal_recon": rec_pending},
                },
                ensure_ascii=False,
                indent=2,
            )

        if tool_name == "inject_task_directive":
            from app.orchestrator.manager import manager
            from app.rbac_audit import record_audit_event

            tid = str(args.get("task_id") or "").strip()
            directive = str(args.get("directive") or "").strip()
            target_id = str(args.get("target_id") or "").strip()
            if not tid or not directive:
                return "注入失败：task_id 与 directive 均为必填。"
            runner = manager.get_runner(tid)
            if runner is None:
                return f"任务 {tid} 当前没有运行中的调度器，请先启动任务。"
            if target_id:
                res = manager.inject_directive(tid, target_id, directive)
                record_audit_event("chat.directive.inject", actor="commander", resource_type="target", resource_id=target_id, detail={"task_id": tid, "directive": directive[:200]})
                return json.dumps(res, ensure_ascii=False)
            live = runner.live_workers()
            if not live:
                return f"任务 {tid} 当前没有正在运行的 Worker。"
            sent = []
            for w in live:
                wid = str(w.get("target_id") or "")
                if wid:
                    r = manager.inject_directive(tid, wid, directive)
                    if r.get("ok"):
                        sent.append(wid)
            record_audit_event("chat.directive.broadcast", actor="commander", resource_type="task", resource_id=tid, detail={"targets": sent, "directive": directive[:200]})
            return json.dumps({"ok": bool(sent), "task_id": tid, "injected_targets": sent}, ensure_ascii=False)

        if tool_name == "enqueue_exploration_intent":
            from urllib.parse import urlparse
            from app.db.models import ExplorationIntent
            from app.orchestrator.manager import manager
            from app.rbac_audit import record_audit_event

            tid = str(args.get("task_id") or "").strip()
            t_url = str(args.get("target_url") or "").strip()
            title = str(args.get("title") or "").strip()[:300]
            if not tid or not t_url or not title:
                return "注入失败：task_id、target_url 与 title 不能为空。"
            task = await session.get(Task, tid)
            if not task:
                return f"未找到任务：{tid}"
            host = (urlparse(t_url).netloc or t_url).lower()[:255]
            it = ExplorationIntent(
                task_id=tid,
                target_url=t_url[:500],
                host=host,
                dimension=str(args.get("dimension") or "audit_verify")[:64],
                title=title,
                hypothesis=str(args.get("hypothesis") or title)[:500],
                directive=str(args.get("directive") or title)[:800],
                priority=float(args.get("priority") or 190.0),
                state="open",
            )
            session.add(it)
            await session.commit()
            woke = manager.trigger_planner_wakeup(tid)
            record_audit_event("chat.intent.enqueue", actor="commander", resource_type="intent", resource_id=it.id, detail={"task_id": tid, "title": title})
            return json.dumps({"ok": True, "intent_id": it.id, "task_id": tid, "planner_woken": woke}, ensure_ascii=False)

        if tool_name == "decide_task_approval":
            from app.fusion import intercept
            from app.rbac_audit import record_audit_event
            from app.tools import internal_recon

            src = str(args.get("source") or "").strip().lower()
            item_id = str(args.get("item_id") or "").strip()
            dec = str(args.get("decision") or "").strip().lower()
            note = str(args.get("note") or "")
            approve = dec in ("approve", "approved", "allow")
            if src == "intercept":
                res = intercept.decide_intercept(item_id, "approve" if approve else "deny", note)
                if res is None:
                    return f"审批项不存在或已处理：{item_id}"
            elif src == "internal_recon":
                res = internal_recon.decide_internal_recon_approval(item_id, approve=approve, note=note)
                if not res.get("ok"):
                    return str(res.get("error") or f"内网审批项不存在：{item_id}")
            else:
                return f"不支持的审批来源：{src}"
            record_audit_event(
                f"chat.approval.{src}.{'approve' if approve else 'deny'}",
                actor="commander",
                resource_type=src,
                resource_id=item_id,
                detail={"note": note},
            )
            return json.dumps({"ok": True, "source": src, "item_id": item_id, "approved": approve}, ensure_ascii=False)

    return f"未知工具：{tool_name}"


# ── 构建历史对话消息窗口 ──────────────────────────────────────
def _resolve_chat_agent_meta(agent_key: str) -> dict[str, str]:
    norm_key = _normalize_agent_key(agent_key)
    if norm_key in _CHAT_AGENTS_MAP:
        base = _CHAT_AGENTS_MAP[norm_key]
        try:
            from app.fusion.agent_assembly import apply_agent_prompt_assembly

            sys_p = apply_agent_prompt_assembly("assistant", base["system_prompt"])
        except Exception:
            sys_p = base["system_prompt"]
        return {"key": base["key"], "name": base["name"], "description": base["description"], "system_prompt": sys_p}

    try:
        from app.fusion.agent_assembly import apply_agent_prompt_assembly, get_agent_profile_detail

        prof = get_agent_profile_detail(norm_key)
        raw_base = prof.get("custom_prompt") or f"你是 {prof.get('name', norm_key)}。{prof.get('description', '')}"
        sys_p = apply_agent_prompt_assembly(norm_key, raw_base)
        return {"key": prof["key"], "name": prof["name"], "description": prof["description"], "system_prompt": sys_p}
    except Exception:
        fallback = CHAT_AGENTS[0]
        return fallback


async def _load_conversation_history_messages(
    session: AsyncSession,
    conv: ChatConversation,
    *,
    max_turns: int = 24,
) -> list[dict[str, Any]]:
    agent_info = _resolve_chat_agent_meta(conv.agent_key)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": agent_info["system_prompt"]},
    ]
    rows = (
        await session.execute(
            select(ChatActivity)
            .where(
                ChatActivity.conversation_id == conv.id,
                ChatActivity.kind.in_(("user", "assistant")),
            )
            .order_by(desc(ChatActivity.id))
            .limit(max_turns * 2)
        )
    ).scalars().all()
    rows.reverse()
    for row in rows:
        content = (row.text or "").strip()
        if not content:
            continue
        messages.append({"role": "user" if row.kind == "user" else "assistant", "content": content})
    return messages


async def _append_activity(
    conv_id: str,
    kind: str,
    *,
    text: str = "",
    detail: str = "",
    tool_name: str = "",
    attachments: list[dict[str, Any]] | None = None,
    meta: dict[str, Any] | None = None,
    input_tokens: int = 0,
    output_tokens: int = 0,
) -> ChatActivity:
    async with SessionLocal() as session:
        act = ChatActivity(
            conversation_id=conv_id,
            kind=kind,
            text=text,
            detail=detail,
            tool_name=tool_name,
            attachments=attachments or [],
            meta=meta or {},
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )
        session.add(act)
        conv = await session.get(ChatConversation, conv_id)
        if conv is not None:
            conv.updated_at = datetime.now(timezone.utc)
        await session.commit()
        await session.refresh(act)
        return act


async def _run_conversation_turn(
    conv_id: str,
    agent_messages: list[dict[str, Any]],
    model_override: str,
    cancel_event: threading.Event,
) -> None:
    started = time.perf_counter()
    usage_key = f"chat-{conv_id}-{uuid.uuid4().hex[:8]}"
    used_model = model_override or ""
    try:
        llm = _build_chat_llm_client(model_override=model_override, usage_key=usage_key)
        if llm is None:
            await _append_activity(
                conv_id,
                "error",
                text="尚未配置可用的大模型 API Key，请先前往「模型与多角色路由」或「系统设置」完成配置。",
            )
            return

        messages = list(agent_messages)
        final_text = ""

        for round_idx in range(_MAX_TOOL_ROUNDS):
            if cancel_event.is_set():
                await _append_activity(conv_id, "stopped", text="已手动停止当前生成。")
                return

            last_round = round_idx == _MAX_TOOL_ROUNDS - 1
            call_messages = messages
            if last_round:
                call_messages = messages + [{
                    "role": "user",
                    "content": "请基于以上已检索的信息直接给出完整结论，不要再发起新的工具调用。",
                }]

            msg = await asyncio.to_thread(
                llm.chat,
                call_messages,
                CHAT_TOOLS,
                "none" if last_round else "auto",
                0.3,
            )

            if cancel_event.is_set():
                await _append_activity(conv_id, "stopped", text="已手动停止当前生成。")
                return

            reasoning = str(getattr(msg, "reasoning_content", "") or "").strip()
            if reasoning:
                await _append_activity(
                    conv_id,
                    "thinking",
                    text="推理思考过程",
                    detail=reasoning,
                )

            tool_calls = getattr(msg, "tool_calls", None) or []
            content = str(getattr(msg, "content", "") or "").strip()

            if tool_calls and not last_round:
                if content:
                    await _append_activity(conv_id, "thinking", text=content)

                assistant_msg: dict[str, Any] = {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                        }
                        for tc in tool_calls
                    ],
                }
                messages.append(assistant_msg)

                for tc in tool_calls:
                    if cancel_event.is_set():
                        await _append_activity(conv_id, "stopped", text="已手动停止当前生成。")
                        return
                    t_name = tc.function.name
                    raw_args = tc.function.arguments or "{}"
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except Exception:
                        parsed_args = {}

                    await _append_activity(
                        conv_id,
                        "tool_use",
                        text=f"调用工具 `{t_name}`",
                        detail=json.dumps(parsed_args, ensure_ascii=False, indent=2),
                        tool_name=t_name,
                    )

                    t0 = time.perf_counter()
                    try:
                        tool_output = await _execute_chat_tool(conv_id, t_name, parsed_args)
                    except Exception as exc:
                        tool_output = f"工具执行失败：{exc}"
                    dur_ms = int((time.perf_counter() - t0) * 1000)

                    await _append_activity(
                        conv_id,
                        "tool_result",
                        text=f"`{t_name}` 返回结果（{dur_ms}ms）",
                        detail=tool_output,
                        tool_name=t_name,
                        meta={"duration_ms": dur_ms},
                    )
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": tool_output[:12000],
                    })
                continue

            final_text = content or "（模型未返回正文内容）"
            await _append_activity(conv_id, "assistant", text=final_text)
            break

        snap = usage_snapshot(usage_key)
        used_model = str(snap.get("model") or used_model or "")
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        await _append_activity(
            conv_id,
            "result",
            text=f"本轮完成 · {elapsed_ms}ms",
            meta={"elapsed_ms": elapsed_ms, "model": used_model},
            input_tokens=int(snap.get("prompt_tokens") or 0),
            output_tokens=int(snap.get("completion_tokens") or 0),
        )
    except (LLMError, RuntimeError) as exc:
        await _append_activity(conv_id, "error", text=f"模型请求失败：{exc}")
    except asyncio.CancelledError:
        await _append_activity(conv_id, "stopped", text="对话任务已取消。")
    except Exception as exc:
        logger.exception("chat turn failed for conv=%s", conv_id)
        await _append_activity(conv_id, "error", text=f"对话执行异常：{exc}")
    finally:
        clear_usage(usage_key)
        with _CHAT_STATE_LOCK:
            _CHAT_BUSY.discard(conv_id)
            _CHAT_CANCEL_EVENTS.pop(conv_id, None)
            _CHAT_TASKS.pop(conv_id, None)


# ── API 路由 ──────────────────────────────────────────────────
@router.get("/agents")
async def list_chat_agents(session: AsyncSession = Depends(get_session)):
    """返回 Riddle 1.0 唯一无角色 Super-Agent 与可用模型选项。"""
    await refresh_cache(session)
    models = _available_model_options()
    base_list = [
        {"key": a["key"], "name": a["name"], "description": a["description"]}
        for a in CHAT_AGENTS
    ]
    return {
        "agents": base_list,
        "models": models,
        "llm_ready": bool(resolve_llm_providers(None)),
    }


@router.get("/mentions")
async def search_chat_mentions(
    kind: str = Query("", description="finding / task / target / intel / 留空全量"),
    q: str = Query("", description="搜索关键字"),
    limit: int = Query(15, ge=1, le=30),
    session: AsyncSession = Depends(get_session),
):
    """支持在对话框中输入 @ 实时检索平台漏洞、任务、目标与情报。"""
    needle = (q or "").strip()
    like = f"%{needle}%"
    items: list[dict[str, str]] = []
    kinds = [kind] if kind in {"finding", "task", "target", "intel"} else ["finding", "task", "target", "intel"]
    per_kind = limit if len(kinds) == 1 else max(4, limit // len(kinds) + 1)

    if "finding" in kinds:
        stmt = select(Finding).where(Finding.status != "superseded")
        if needle:
            stmt = stmt.where(or_(Finding.title.ilike(like), Finding.vuln_type.ilike(like), Finding.target_url.ilike(like)))
        rows = (await session.execute(stmt.order_by(desc(Finding.created_at)).limit(per_kind))).scalars().all()
        for f in rows:
            items.append({
                "kind": "finding",
                "id": f.id,
                "label": f.title[:80],
                "description": f"{f.vuln_type} · {f.target_url}",
            })

    if "task" in kinds:
        stmt = select(Task)
        if needle:
            stmt = stmt.where(or_(Task.name.ilike(like), Task.fofa_query.ilike(like)))
        rows = (await session.execute(stmt.order_by(desc(Task.updated_at)).limit(per_kind))).scalars().all()
        for t in rows:
            items.append({
                "kind": "task",
                "id": t.id,
                "label": t.name[:80],
                "description": f"{t.status} · {t.engine or 'fofa'} · {t.fofa_query[:60]}",
            })

    if "target" in kinds:
        stmt = select(Target)
        if needle:
            stmt = stmt.where(or_(Target.host.ilike(like), Target.url.ilike(like), Target.title.ilike(like), Target.school.ilike(like)))
        rows = (await session.execute(stmt.order_by(desc(Target.priority_score)).limit(per_kind))).scalars().all()
        for tg in rows:
            items.append({
                "kind": "target",
                "id": tg.id,
                "label": (tg.host or tg.url)[:80],
                "description": f"{tg.school or tg.title or tg.url} ({tg.status})",
            })

    if "intel" in kinds:
        stmt = select(Intel)
        if needle:
            stmt = stmt.where(or_(Intel.match_key.ilike(like), Intel.summary.ilike(like)))
        rows = (await session.execute(stmt.order_by(desc(Intel.hit_count)).limit(per_kind))).scalars().all()
        for it in rows:
            items.append({
                "kind": "intel",
                "id": it.id,
                "label": (it.summary or it.match_key)[:80],
                "description": f"{it.kind} · {it.match_key} · 命中 {it.hit_count}",
            })

    return {"items": items[:limit]}


@router.get("/conversations")
async def list_conversations(session: AsyncSession = Depends(get_session)):
    """列出全部对话会话（置顶优先，其后按最近活跃时间倒序）。"""
    rows = (
        await session.execute(
            select(ChatConversation).order_by(
                desc(ChatConversation.pinned),
                desc(ChatConversation.pinned_at),
                desc(ChatConversation.updated_at),
            )
        )
    ).scalars().all()
    if not rows:
        return {"conversations": []}

    conv_ids = [c.id for c in rows]
    stats_rows = (
        await session.execute(
            select(
                ChatActivity.conversation_id,
                func.count(ChatActivity.id),
                func.coalesce(func.sum(ChatActivity.input_tokens), 0),
                func.coalesce(func.sum(ChatActivity.output_tokens), 0),
                func.coalesce(func.max(ChatActivity.id), 0),
            )
            .where(ChatActivity.conversation_id.in_(conv_ids))
            .group_by(ChatActivity.conversation_id)
        )
    ).all()
    stats_map = {
        cid: (int(cnt or 0), int(inp or 0), int(outp or 0), int(max_id or 0))
        for cid, cnt, inp, outp, max_id in stats_rows
    }
    try:
        from app.superagent.task_chat_bridge import pending_input_counts_by_conversation

        pending_map = pending_input_counts_by_conversation()
    except Exception:
        pending_map = {}

    items = []
    for c in rows:
        cnt, inp, outp, max_id = stats_map.get(c.id, (0, 0, 0, 0))
        items.append(
            _conv_dto(
                c,
                running=_is_busy(c.id),
                message_count=cnt,
                input_tokens=inp,
                output_tokens=outp,
                pending_input_count=pending_map.get(c.id, 0),
                latest_activity_id=max_id,
            )
        )
    return {"conversations": items}


@router.post("/conversations")
async def create_conversation(
    req: ConversationCreateRequest,
    session: AsyncSession = Depends(get_session),
):
    agent_key = _normalize_agent_key(req.agent_key)
    if agent_key not in _CHAT_AGENTS_MAP:
        try:
            from app.fusion.agent_assembly import get_agent_profile_detail

            get_agent_profile_detail(agent_key)
        except Exception:
            raise HTTPException(status_code=400, detail=f"未知对话角色：{agent_key}")
    title = (req.title or "").strip() or "新对话"
    if len(title) > _MAX_TITLE_LEN:
        raise HTTPException(status_code=400, detail=f"标题最多 {_MAX_TITLE_LEN} 个字符")
    conv = ChatConversation(
        agent_key=agent_key,
        title=title,
        model_override=(req.model_override or "").strip()[:200],
    )
    session.add(conv)
    await session.commit()
    await session.refresh(conv)
    return _conv_dto(conv, running=False)


@router.patch("/conversations/{conv_id}")
async def update_conversation(
    conv_id: str,
    req: ConversationPatchRequest,
    session: AsyncSession = Depends(get_session),
):
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")
    if req.title is None and req.pinned is None and req.model_override is None:
        raise HTTPException(status_code=400, detail="请至少提供一项待更新字段")
    if req.title is not None:
        title = req.title.strip()
        if not title:
            raise HTTPException(status_code=400, detail="标题不能为空")
        if len(title) > _MAX_TITLE_LEN:
            raise HTTPException(status_code=400, detail=f"标题最多 {_MAX_TITLE_LEN} 个字符")
        conv.title = title
    if req.pinned is not None:
        conv.pinned = bool(req.pinned)
        conv.pinned_at = datetime.now(timezone.utc) if conv.pinned else None
    if req.model_override is not None:
        conv.model_override = req.model_override.strip()[:200]
    conv.updated_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(conv)
    return _conv_dto(conv, running=_is_busy(conv.id))


@router.delete("/conversations/{conv_id}")
async def delete_conversation(
    conv_id: str,
    session: AsyncSession = Depends(get_session),
):
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")
    _cancel_conversation(conv_id)
    await session.delete(conv)
    await session.commit()
    shutil.rmtree(_conv_upload_dir(conv_id), ignore_errors=True)
    return {"ok": True, "deleted": conv_id}


@router.post("/conversations/batch-delete")
async def batch_delete_conversations(
    req: BatchDeleteRequest,
    session: AsyncSession = Depends(get_session),
):
    unique_ids: list[str] = []
    seen: set[str] = set()
    for cid in req.ids:
        clean = str(cid or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            unique_ids.append(clean)
    if not unique_ids or len(unique_ids) > _MAX_BATCH_DELETE:
        raise HTTPException(status_code=400, detail=f"ids 数量必须为 1-{_MAX_BATCH_DELETE}")

    existing_ids = set(
        (
            await session.execute(
                select(ChatConversation.id).where(ChatConversation.id.in_(unique_ids))
            )
        ).scalars().all()
    )
    for cid in existing_ids:
        _cancel_conversation(cid)

    if existing_ids:
        await session.execute(
            delete(ChatActivity).where(ChatActivity.conversation_id.in_(existing_ids))
        )
        await session.execute(
            delete(ChatConversation).where(ChatConversation.id.in_(existing_ids))
        )
        await session.commit()
        for cid in existing_ids:
            shutil.rmtree(_conv_upload_dir(cid), ignore_errors=True)

    return {
        "items": [
            {"id": cid, "ok": cid in existing_ids, "error": "" if cid in existing_ids else "对话不存在"}
            for cid in unique_ids
        ]
    }


@router.get("/conversations/{conv_id}/messages")
async def list_conversation_messages(
    conv_id: str,
    since: int | None = Query(None, ge=0),
    before: int | None = Query(None, ge=1),
    limit: int = Query(200, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
):
    """支持增量拉取（?since=cursor）与向上翻页（?before=id）。"""
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")

    tok_row = (
        await session.execute(
            select(
                func.coalesce(func.sum(ChatActivity.input_tokens), 0),
                func.coalesce(func.sum(ChatActivity.output_tokens), 0),
            ).where(ChatActivity.conversation_id == conv_id)
        )
    ).one()
    token_usage = {"input_tokens": int(tok_row[0] or 0), "output_tokens": int(tok_row[1] or 0)}
    running = _is_busy(conv_id)

    if since is not None:
        rows = (
            await session.execute(
                select(ChatActivity)
                .where(and_(ChatActivity.conversation_id == conv_id, ChatActivity.id > since))
                .order_by(ChatActivity.id.asc())
                .limit(max(limit, 500))
            )
        ).scalars().all()
        cursor = rows[-1].id if rows else since
        return {
            "items": [_activity_dto(a, include_detail=False) for a in rows],
            "cursor": cursor,
            "running": running,
            "has_more": False,
            "token_usage": token_usage,
        }

    stmt = select(ChatActivity).where(ChatActivity.conversation_id == conv_id)
    if before is not None:
        stmt = stmt.where(ChatActivity.id < before)
    rows = (await session.execute(stmt.order_by(ChatActivity.id.desc()).limit(limit + 1))).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    rows.reverse()
    cursor = rows[-1].id if rows else (before or 0)
    return {
        "items": [_activity_dto(a, include_detail=False) for a in rows],
        "cursor": cursor,
        "running": running,
        "has_more": has_more,
        "token_usage": token_usage,
    }


@router.get("/conversations/{conv_id}/messages/{seq}/detail")
async def get_message_detail(
    conv_id: str,
    seq: int,
    session: AsyncSession = Depends(get_session),
):
    act = (
        await session.execute(
            select(ChatActivity).where(
                and_(ChatActivity.conversation_id == conv_id, ChatActivity.id == seq)
            )
        )
    ).scalar_one_or_none()
    if not act:
        raise HTTPException(status_code=404, detail="消息步骤不存在")
    return {"detail": act.detail or ""}


@router.post("/conversations/{conv_id}/uploads")
async def upload_chat_file(
    conv_id: str,
    file: UploadFile = File(...),
    session: AsyncSession = Depends(get_session),
):
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")
    raw = await file.read(_MAX_UPLOAD_BYTES + 1)
    if len(raw) > _MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="单个附件大小不能超过 10MB")

    safe_name = _sanitize_filename(file.filename or "upload.txt")
    stored_name = f"{uuid.uuid4().hex[:8]}_{safe_name}"
    target_dir = _conv_upload_dir(conv_id)
    target_dir.mkdir(parents=True, exist_ok=True)
    target_path = target_dir / stored_name
    target_path.write_bytes(raw)
    return {
        "name": safe_name,
        "path": stored_name,
        "size": len(raw),
        "content_type": file.content_type or "application/octet-stream",
    }


@router.post("/conversations/{conv_id}/messages")
async def send_conversation_message(
    conv_id: str,
    req: SendMessageRequest,
    session: AsyncSession = Depends(get_session),
):
    await refresh_cache(session)
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")

    msg_text = (req.message or "").strip()
    attachments = [a.model_dump() for a in (req.attachments or [])]
    if not msg_text and not attachments:
        raise HTTPException(status_code=400, detail="消息内容不能为空")

    if not resolve_llm_providers(None):
        raise HTTPException(
            status_code=503,
            detail="尚未配置大模型 API Key，请先在「模型与多角色路由」或「系统设置」中配置后再发起对话",
        )

    with _CHAT_STATE_LOCK:
        if conv_id in _CHAT_BUSY:
            raise HTTPException(status_code=409, detail="当前对话正在生成中，请等待完成或先点击停止")
        _CHAT_BUSY.add(conv_id)
        cancel_event = threading.Event()
        _CHAT_CANCEL_EVENTS[conv_id] = cancel_event

    try:
        mentions_ctx, resolved_mentions = await _resolve_mentions_context(session, msg_text)

        # 自动使用首条消息更新默认标题
        if conv.title == "新对话":
            auto_title = re.sub(r"\s+", " ", msg_text).strip() or (attachments[0]["name"] if attachments else "新对话")
            conv.title = auto_title[:42]

        user_activity = ChatActivity(
            conversation_id=conv_id,
            kind="user",
            text=msg_text or f"（上传了 {len(attachments)} 个附件）",
            attachments=attachments,
            meta={"mentions": resolved_mentions} if resolved_mentions else {},
        )
        session.add(user_activity)
        conv.updated_at = datetime.now(timezone.utc)
        await session.commit()
        await session.refresh(user_activity)

        history_messages = await _load_conversation_history_messages(session, conv)
        # 为最后一条 user 消息追加 @引用实体、绑定任务上下文与附件可读提示（不污染落盘的用户原文）
        extra_blocks: list[str] = []
        bound_tid = str(req.task_id or "").strip()
        if bound_tid:
            try:
                live_snap = await _execute_chat_tool(conv_id, "get_task_live_status", {"task_id": bound_tid})
                extra_blocks.append(f"【当前介入任务实时快照（task_id={bound_tid}）】\n```json\n{live_snap[:3500]}\n```")
            except Exception:
                pass
        if mentions_ctx:
            extra_blocks.append(mentions_ctx)
        if attachments:
            att_lines = ["【本轮上传附件】"]
            for a in attachments:
                att_lines.append(f"- {a['name']} (stored: {a['path']}, {a.get('size', 0)} bytes)")
                # 小文本文件直接内联前 4000 字，避免多余工具往返
                if int(a.get("size") or 0) <= 64 * 1024:
                    preview_txt = _safe_read_attachment(conv_id, a["path"], max_chars=4000)
                    att_lines.append(f"```text\n{preview_txt}\n```")
            extra_blocks.append("\n".join(att_lines))

        if extra_blocks and history_messages and history_messages[-1]["role"] == "user":
            history_messages[-1]["content"] = (
                history_messages[-1]["content"] + "\n\n" + "\n\n".join(extra_blocks)
            )

        bg_task = asyncio.create_task(
            _run_conversation_turn(conv_id, history_messages, conv.model_override or "", cancel_event)
        )
        with _CHAT_STATE_LOCK:
            _CHAT_TASKS[conv_id] = bg_task

        return {
            "ok": True,
            "running": True,
            "user_activity": _activity_dto(user_activity),
            "conversation": _conv_dto(conv, running=True),
        }
    except Exception:
        with _CHAT_STATE_LOCK:
            _CHAT_BUSY.discard(conv_id)
            _CHAT_CANCEL_EVENTS.pop(conv_id, None)
        raise


@router.post("/conversations/{conv_id}/stop")
async def stop_conversation(
    conv_id: str,
    session: AsyncSession = Depends(get_session),
):
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")
    stopped = _cancel_conversation(conv_id)
    return {"ok": True, "status": "stopping" if stopped else "idle"}


@router.post("/conversations/{conv_id}/side-question")
async def ask_side_question(
    conv_id: str,
    req: SideQuestionRequest,
    session: AsyncSession = Depends(get_session),
):
    """旁路提问（/btw）：读取当前会话最近上下文并单轮快答，不打断主对话、不污染主记录。"""
    await refresh_cache(session)
    conv = await session.get(ChatConversation, conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="对话不存在")
    question = (req.question or "").strip()
    if not question:
        raise HTTPException(status_code=400, detail="旁路提问内容不能为空")

    usage_key = f"sideq-{conv_id}-{uuid.uuid4().hex[:8]}"
    llm = _build_chat_llm_client(model_override=conv.model_override or "", usage_key=usage_key)
    if llm is None:
        raise HTTPException(status_code=503, detail="尚未配置大模型 API Key")

    recent = (
        await session.execute(
            select(ChatActivity)
            .where(
                ChatActivity.conversation_id == conv_id,
                ChatActivity.kind.in_(("user", "assistant")),
            )
            .order_by(desc(ChatActivity.id))
            .limit(10)
        )
    ).scalars().all()
    recent.reverse()

    ctx_lines = [
        f"{'用户' if r.kind == 'user' else '助手'}：{(r.text or '')[:800]}"
        for r in recent
        if (r.text or "").strip()
    ]
    system_prompt = (
        "你是知蠹 Riddle 旁路快答助手（/btw 模式）。"
        "请结合下方主对话摘要直接、简明地回答用户的旁路问题。"
        "注意：旁路提问不能调用任何工具，也不会写入主会话历史。"
    )
    user_content = question
    if ctx_lines:
        user_content = "【当前主对话最近上下文】\n" + "\n\n".join(ctx_lines) + "\n\n【旁路问题】\n" + question

    started = time.perf_counter()
    try:
        msg = await asyncio.to_thread(
            llm.chat,
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            None,
            None,
            0.3,
        )
        answer = str(getattr(msg, "content", "") or "").strip() or "（模型未返回回答）"
        snap = usage_snapshot(usage_key)
        return {
            "ok": True,
            "answer": answer,
            "model": str(snap.get("model") or conv.model_override or ""),
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "input_tokens": int(snap.get("prompt_tokens") or 0),
            "output_tokens": int(snap.get("completion_tokens") or 0),
        }
    except (LLMError, RuntimeError) as exc:
        raise HTTPException(status_code=502, detail=f"旁路提问失败：{exc}") from exc
    finally:
        clear_usage(usage_key)
