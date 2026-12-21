"""Agent 四维可组装中心（Agent ↔ 提示词/版本回滚 ↔ 模型/思考强度 ↔ Skill包 ↔ MCP ↔ 工具）与装配链路透视。

核心能力：
1. 统一纳管内置执行/对话 Agent（`planner`, `worker`, `reverse_agent`, `reviewer`, `escalate`, `killsweep`, `judge`, `assistant`）
   并支持用户创建自定义专属 Agent（如 `custom_api_auditor`），新建后同步出现在 Agent 中心与 `/chat` 对话列表。
2. 独立提示词叠加（`append` / `prepend` / `replace`）+ 每次修改自动落盘历史版本（支持版本对比与一键回滚）。
3. 分角色思考强度解耦（`reasoning_effort`: `"" | "low" | "medium" | "high"`）与专属模型绑定。
4. 四维权限矩阵：按 Agent 自由勾选可见的 `Skill 技能包`、`外部 MCP 服务`、`内置工具` 与 `自定义工具`。
5. 全链路装配透视图（Gate-Flow Chain Projection）：只读返回任意 Agent 最终进入 LLM 的完整分段结构、字符/Token 估算与隔离项。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH

_AGENT_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{1,40}$")
VALID_PROMPT_MODES = ("append", "prepend", "replace")
VALID_EFFORTS = ("", "low", "medium", "high")

_LOCK = threading.Lock()
_INIT_DBS: set[str] = set()

BUILTIN_AGENT_SEEDS: list[dict[str, Any]] = [
    {
        "key": "planner",
        "name": "Planner · 战略规划与意图编排",
        "stage": "01 规划层",
        "description": "基于双图资产覆盖缺口与逆向产出，动态拆解高价值探索意图并管理多步攻击链依赖。",
        "default_effort": "high",
        "default_skills": ["web-api-hunting", "whitebox-code-review", "firmware-device-audit"],
        "base_prompt_summary": "内置纵深轨/双轨战略规划器提示词（目标覆盖矩阵驱动 + 0..4 条高优意图派发纪律）。",
    },
    {
        "key": "reverse_agent",
        "name": "Reverse · 客户端与固件逆向智能体",
        "stage": "02 逆向层",
        "description": "自动解包 .apk、.wxapkg、固件镜像与源码包，提取后端域名、API 契约与测绘指纹自动入队。",
        "default_effort": "medium",
        "default_skills": ["mobile-apk-reverse", "miniprogram-audit", "firmware-device-audit"],
        "base_prompt_summary": "内置客户端解包、嵌入式管理面指纹合成与空间测绘候选提取流水线准则。",
    },
    {
        "key": "worker",
        "name": "Worker · 自主渗透与漏洞复现",
        "stage": "03 执行层",
        "description": "多路并发调用 HTTP/会话越权/浏览器/OOB/MCP/自定义工具开展完整漏洞复现与实证留痕。",
        "default_effort": "medium",
        "default_skills": [
            "web-api-hunting",
            "mobile-apk-reverse",
            "miniprogram-audit",
            "firmware-device-audit",
            "whitebox-code-review",
            "src-compliance-report",
        ],
        "base_prompt_summary": "内置自主侦察、A/B 越权核验、注入/命令复现与 ToolOutputLedger 真实证据取证准则。",
    },
    {
        "key": "reviewer",
        "name": "Reviewer · 独立复核与证据审计",
        "stage": "04 审校层",
        "description": "独立复现核验 Worker 提交的 PoC 与原始响应包，结合 L1-L4 机械门禁裁决通过、降级或打回深挖。",
        "default_effort": "medium",
        "default_skills": ["src-compliance-report"],
        "base_prompt_summary": "内置二审独立复现准则、幻觉拦截规则与 SRC 危害定级矩阵。",
    },
    {
        "key": "escalate",
        "name": "Escalate · 攻击链延伸与危害扩大",
        "stage": "05 深挖层",
        "description": "针对中低危突破口或凭据线索自动串联后续跳点，证明更高层级的业务与权限控制影响。",
        "default_effort": "high",
        "default_skills": ["web-api-hunting", "whitebox-code-review"],
        "base_prompt_summary": "内置多跳攻击链串联与无害化高阶影响证明提示词。",
    },
    {
        "key": "killsweep",
        "name": "Killsweep · 同款产品指纹通杀",
        "stage": "06 扩面层",
        "description": "从已确认通用产品漏洞自动提炼精准测绘指纹，跨全网检索同款资产并执行验证。",
        "default_effort": "low",
        "default_skills": ["firmware-device-audit", "src-compliance-report"],
        "base_prompt_summary": "内置通用组件识别、跨引擎指纹提炼与防误伤验证准则。",
    },
    {
        "key": "judge",
        "name": "Judge · 窄视野安全护栏判官",
        "stage": "07 护栏层",
        "description": "以零外部污染的窄视野独立裁决高危敏感命令（allow / deny / ask），守住授权测试合规红线。",
        "default_effort": "low",
        "default_skills": [],
        "base_prompt_summary": "内置三层命令拦截严格 JSON 裁决提示词（隔离外部响应防提示注入）。",
    },
    {
        "key": "assistant",
        "name": "Chat · 对话交互安全专家",
        "stage": "08 交互层",
        "description": "面向 /chat 工作台的交互式安全顾问，支持 @ 平台实体引用、附件分析、技能查阅与外接工具调用。",
        "default_effort": "medium",
        "default_skills": ["web-api-hunting", "whitebox-code-review", "src-compliance-report"],
        "base_prompt_summary": "内置交互式研判、代码审计与平台数据检索系统提示词。",
    },
]

BUILTIN_AGENT_MAP = {item["key"]: item for item in BUILTIN_AGENT_SEEDS}


def ensure_agent_assembly_schema(db_path: str | Path | None = None) -> str:
    target_db = str(db_path or DB_PATH)
    if target_db in _INIT_DBS:
        return target_db
    with _LOCK:
        if target_db in _INIT_DBS:
            return target_db
        Path(target_db).parent.mkdir(parents=True, exist_ok=True)
        conn = _gateway_connect(target_db, timeout=8.0)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS agent_profiles (
                    key TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    stage TEXT NOT NULL DEFAULT '自定义智能体',
                    description TEXT NOT NULL DEFAULT '',
                    builtin INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    prompt_mode TEXT NOT NULL DEFAULT 'append',
                    custom_prompt TEXT NOT NULL DEFAULT '',
                    llm_model_override TEXT NOT NULL DEFAULT '',
                    reasoning_effort TEXT NOT NULL DEFAULT '',
                    max_turns INTEGER NOT NULL DEFAULT 0,
                    timeout_sec INTEGER NOT NULL DEFAULT 600,
                    wrapup_prompt TEXT NOT NULL DEFAULT '',
                    bound_skills_json TEXT NOT NULL DEFAULT '[]',
                    bound_mcps_json TEXT NOT NULL DEFAULT '[]',
                    disabled_tools_json TEXT NOT NULL DEFAULT '[]',
                    custom_tools_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_prompt_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_key TEXT NOT NULL,
                    version_num INTEGER NOT NULL,
                    prompt_mode TEXT NOT NULL DEFAULT 'append',
                    custom_prompt TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_agent_prompt_ver_key
                    ON agent_prompt_versions(agent_key, version_num DESC);
                """
            )
            now_iso = datetime.now(timezone.utc).isoformat()
            for seed in BUILTIN_AGENT_SEEDS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO agent_profiles (
                        key, name, stage, description, builtin, enabled,
                        prompt_mode, custom_prompt, llm_model_override, reasoning_effort,
                        max_turns, timeout_sec, wrapup_prompt,
                        bound_skills_json, bound_mcps_json, disabled_tools_json, custom_tools_json, updated_at
                    ) VALUES (?, ?, ?, ?, 1, 1, 'append', '', '', ?, 0, 600, '', ?, '["*"]', '[]', '["*"]', ?)
                    """,
                    (
                        seed["key"],
                        seed["name"],
                        seed["stage"],
                        seed["description"],
                        seed["default_effort"],
                        json.dumps(seed["default_skills"], ensure_ascii=False),
                        now_iso,
                    ),
                )
            conn.commit()
            _INIT_DBS.add(target_db)
        finally:
            conn.close()
    return target_db


def _loads_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if str(x).strip()]
    try:
        arr = json.loads(raw or "[]")
        return [str(x) for x in arr if str(x).strip()] if isinstance(arr, list) else []
    except Exception:
        return []


def _row_to_agent_dto(
    row: sqlite3.Row,
    *,
    all_mcp_ids: list[str] | None = None,
    all_custom_tool_names: list[str] | None = None,
    builtin_tools_total: int = 0,
) -> dict[str, Any]:
    key = str(row["key"])
    bound_skills = _loads_list(row["bound_skills_json"])
    raw_mcps = _loads_list(row["bound_mcps_json"])
    disabled_tools = _loads_list(row["disabled_tools_json"])
    raw_custom_tools = _loads_list(row["custom_tools_json"])

    eff_mcps = (all_mcp_ids or []) if "*" in raw_mcps else [m for m in raw_mcps if not all_mcp_ids or m in all_mcp_ids]
    eff_custom = (
        (all_custom_tool_names or [])
        if "*" in raw_custom_tools
        else [c for c in raw_custom_tools if not all_custom_tool_names or c in all_custom_tools_set(all_custom_tool_names)]
    )
    active_builtin_count = max(0, builtin_tools_total - len(disabled_tools))
    seed_meta = BUILTIN_AGENT_MAP.get(key) or {}

    return {
        "key": key,
        "name": str(row["name"]),
        "stage": str(row["stage"] or "自定义智能体"),
        "description": str(row["description"] or ""),
        "builtin": bool(row["builtin"]),
        "enabled": bool(row["enabled"]),
        "prompt_mode": str(row["prompt_mode"] or "append"),
        "custom_prompt": str(row["custom_prompt"] or ""),
        "has_custom_prompt": bool(str(row["custom_prompt"] or "").strip()),
        "base_prompt_summary": seed_meta.get("base_prompt_summary", "自定义角色系统提示词正文"),
        "llm_model_override": str(row["llm_model_override"] or ""),
        "reasoning_effort": str(row["reasoning_effort"] or ""),
        "max_turns": int(row["max_turns"] or 0),
        "timeout_sec": int(row["timeout_sec"] or 600),
        "wrapup_prompt": str(row["wrapup_prompt"] or ""),
        "bound_skills": bound_skills,
        "bound_mcps": raw_mcps,
        "effective_mcp_ids": eff_mcps,
        "disabled_tools": disabled_tools,
        "custom_tools": raw_custom_tools,
        "skill_count": len(bound_skills),
        "mcp_count": len(eff_mcps),
        "tool_count": active_builtin_count + len(eff_custom),
        "updated_at": str(row["updated_at"] or ""),
    }


def all_custom_tools_set(names: list[str] | None) -> set[str]:
    return set(names or [])


def _catalog_counts(db_path: str | Path | None = None) -> tuple[list[str], list[str], int]:
    mcp_ids: list[str] = []
    custom_names: list[str] = []
    builtin_cnt = 32
    try:
        from app.tools.mcp_client import list_mcp_servers

        mcp_ids = [s["id"] for s in list_mcp_servers(enabled_only=True, db_path=db_path)]
    except Exception:
        pass
    try:
        from app.tools.custom_tools import list_builtin_tool_Editable_names, list_custom_tools

        custom_names = [t["name"] for t in list_custom_tools(enabled_only=True, db_path=db_path)]
        builtin_cnt = len(list_builtin_tool_Editable_names())
    except Exception:
        try:
            from app.tools.schemas import JS_ANALYZER_TOOL_SCHEMAS, SESSION_TOOL_SCHEMAS, TOOL_SCHEMAS

            builtin_cnt = len(TOOL_SCHEMAS) + len(SESSION_TOOL_SCHEMAS) + len(JS_ANALYZER_TOOL_SCHEMAS)
        except Exception:
            pass
    return mcp_ids, custom_names, builtin_cnt


def list_agent_profiles(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    target_db = ensure_agent_assembly_schema(db_path)
    mcp_ids, custom_names, builtin_cnt = _catalog_counts(target_db)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM agent_profiles ORDER BY builtin DESC, stage ASC, key ASC").fetchall()
        return [
            _row_to_agent_dto(
                r,
                all_mcp_ids=mcp_ids,
                all_custom_tool_names=custom_names,
                builtin_tools_total=builtin_cnt,
            )
            for r in rows
        ]
    finally:
        conn.close()


def get_agent_profile_detail(agent_key: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    target_db = ensure_agent_assembly_schema(db_path)
    mcp_ids, custom_names, builtin_cnt = _catalog_counts(target_db)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM agent_profiles WHERE key = ?", ((agent_key or "").strip(),)).fetchone()
        if row is None:
            raise KeyError(f"Agent 不存在：{agent_key}")
        versions = [
            dict(v)
            for v in conn.execute(
                "SELECT id, version_num, prompt_mode, custom_prompt, note, created_at FROM agent_prompt_versions WHERE agent_key = ? ORDER BY version_num DESC LIMIT 25",
                (row["key"],),
            ).fetchall()
        ]
        dto = _row_to_agent_dto(
            row,
            all_mcp_ids=mcp_ids,
            all_custom_tool_names=custom_names,
            builtin_tools_total=builtin_cnt,
        )
        dto["versions"] = versions
        return dto
    finally:
        conn.close()


def create_custom_agent(
    data: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = ensure_agent_assembly_schema(db_path)
    raw_key = str(data.get("key") or "").strip().lower()
    if not _AGENT_KEY_RE.match(raw_key):
        raise ValueError("Agent 标识名须以小写字母开头，仅含小写字母、数字、下划线与连字符（长度 2-41）")
    name = str(data.get("name") or raw_key).strip()[:80]
    desc = str(data.get("description") or "").strip()[:300]
    custom_prompt = str(data.get("custom_prompt") or "").strip()[:8000]
    effort = str(data.get("reasoning_effort") or "medium").strip().lower()
    if effort not in VALID_EFFORTS:
        effort = "medium"
    bound_skills = [str(x).strip() for x in (data.get("bound_skills") or []) if str(x).strip()]
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        exists = conn.execute("SELECT key FROM agent_profiles WHERE key = ?", (raw_key,)).fetchone()
        if exists is not None:
            raise ValueError(f"Agent `{raw_key}` 已存在")
        conn.execute(
            """
            INSERT INTO agent_profiles (
                key, name, stage, description, builtin, enabled,
                prompt_mode, custom_prompt, llm_model_override, reasoning_effort,
                max_turns, timeout_sec, wrapup_prompt,
                bound_skills_json, bound_mcps_json, disabled_tools_json, custom_tools_json, updated_at
            ) VALUES (?, ?, '自定义智能体', ?, 0, 1, 'replace', ?, '', ?, 20, 600, '', ?, '["*"]', '[]', '["*"]', ?)
            """,
            (raw_key, name, desc, custom_prompt, effort, json.dumps(bound_skills, ensure_ascii=False), now_iso),
        )
        if custom_prompt:
            conn.execute(
                """
                INSERT INTO agent_prompt_versions (agent_key, version_num, prompt_mode, custom_prompt, note, created_at)
                VALUES (?, 1, 'replace', ?, '初始创建', ?)
                """,
                (raw_key, custom_prompt, now_iso),
            )
        conn.commit()
    finally:
        conn.close()
    return get_agent_profile_detail(raw_key, db_path=target_db)


def update_agent_profile(
    agent_key: str,
    patch: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = ensure_agent_assembly_schema(db_path)
    clean_key = (agent_key or "").strip()
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM agent_profiles WHERE key = ?", (clean_key,)).fetchone()
        if row is None:
            raise KeyError(f"Agent 不存在：{clean_key}")

        name = str(patch["name"]).strip()[:80] if "name" in patch and patch["name"] is not None else str(row["name"])
        desc = (
            str(patch["description"]).strip()[:300]
            if "description" in patch and patch["description"] is not None
            else str(row["description"])
        )
        enabled = int(bool(patch["enabled"])) if "enabled" in patch and patch["enabled"] is not None else int(row["enabled"])
        p_mode = str(patch.get("prompt_mode") or row["prompt_mode"] or "append").strip().lower()
        if p_mode not in VALID_PROMPT_MODES:
            p_mode = "append"
        c_prompt = (
            str(patch["custom_prompt"])[:8000]
            if "custom_prompt" in patch and patch["custom_prompt"] is not None
            else str(row["custom_prompt"] or "")
        )
        m_over = (
            str(patch["llm_model_override"]).strip()[:120]
            if "llm_model_override" in patch and patch["llm_model_override"] is not None
            else str(row["llm_model_override"] or "")
        )
        effort = (
            str(patch["reasoning_effort"]).strip().lower()
            if "reasoning_effort" in patch and patch["reasoning_effort"] is not None
            else str(row["reasoning_effort"] or "")
        )
        if effort not in VALID_EFFORTS:
            effort = ""
        max_turns = (
            max(0, min(int(patch["max_turns"]), 200))
            if "max_turns" in patch and patch["max_turns"] is not None
            else int(row["max_turns"] or 0)
        )
        timeout_sec = (
            max(30, min(int(patch["timeout_sec"]), 7200))
            if "timeout_sec" in patch and patch["timeout_sec"] is not None
            else int(row["timeout_sec"] or 600)
        )
        wrapup = (
            str(patch["wrapup_prompt"])[:2000]
            if "wrapup_prompt" in patch and patch["wrapup_prompt"] is not None
            else str(row["wrapup_prompt"] or "")
        )

        b_skills = (
            [str(x).strip() for x in patch["bound_skills"] if str(x).strip()]
            if "bound_skills" in patch and isinstance(patch["bound_skills"], list)
            else _loads_list(row["bound_skills_json"])
        )
        b_mcps = (
            [str(x).strip() for x in patch["bound_mcps"] if str(x).strip()]
            if "bound_mcps" in patch and isinstance(patch["bound_mcps"], list)
            else _loads_list(row["bound_mcps_json"])
        )
        dis_tools = (
            [str(x).strip() for x in patch["disabled_tools"] if str(x).strip()]
            if "disabled_tools" in patch and isinstance(patch["disabled_tools"], list)
            else _loads_list(row["disabled_tools_json"])
        )
        c_tools = (
            [str(x).strip() for x in patch["custom_tools"] if str(x).strip()]
            if "custom_tools" in patch and isinstance(patch["custom_tools"], list)
            else _loads_list(row["custom_tools_json"])
        )

        prompt_changed = c_prompt != str(row["custom_prompt"] or "") or p_mode != str(row["prompt_mode"] or "append")
        conn.execute(
            """
            UPDATE agent_profiles
               SET name = ?, description = ?, enabled = ?,
                   prompt_mode = ?, custom_prompt = ?,
                   llm_model_override = ?, reasoning_effort = ?,
                   max_turns = ?, timeout_sec = ?, wrapup_prompt = ?,
                   bound_skills_json = ?, bound_mcps_json = ?,
                   disabled_tools_json = ?, custom_tools_json = ?,
                   updated_at = ?
             WHERE key = ?
            """,
            (
                name,
                desc,
                enabled,
                p_mode,
                c_prompt,
                m_over,
                effort,
                max_turns,
                timeout_sec,
                wrapup,
                json.dumps(b_skills, ensure_ascii=False),
                json.dumps(b_mcps, ensure_ascii=False),
                json.dumps(dis_tools, ensure_ascii=False),
                json.dumps(c_tools, ensure_ascii=False),
                now_iso,
                clean_key,
            ),
        )
        if prompt_changed:
            max_v = conn.execute(
                "SELECT COALESCE(MAX(version_num), 0) FROM agent_prompt_versions WHERE agent_key = ?",
                (clean_key,),
            ).fetchone()[0]
            note = str(patch.get("version_note") or "控制台保存修订")[:120]
            conn.execute(
                """
                INSERT INTO agent_prompt_versions (agent_key, version_num, prompt_mode, custom_prompt, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (clean_key, int(max_v) + 1, p_mode, c_prompt, note, now_iso),
            )
        conn.commit()
    finally:
        conn.close()
    return get_agent_profile_detail(clean_key, db_path=target_db)


def rollback_agent_prompt_version(
    agent_key: str,
    version_id: int,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = ensure_agent_assembly_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        v_row = conn.execute(
            "SELECT * FROM agent_prompt_versions WHERE agent_key = ? AND id = ?",
            ((agent_key or "").strip(), int(version_id)),
        ).fetchone()
        if v_row is None:
            raise KeyError("历史版本不存在")
    finally:
        conn.close()
    return update_agent_profile(
        agent_key,
        {
            "prompt_mode": v_row["prompt_mode"],
            "custom_prompt": v_row["custom_prompt"],
            "version_note": f"回滚至历史版本 v{v_row['version_num']}",
        },
        db_path=target_db,
    )


def delete_custom_agent(agent_key: str, *, db_path: str | Path | None = None) -> bool:
    target_db = ensure_agent_assembly_schema(db_path)
    clean_key = (agent_key or "").strip()
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT builtin FROM agent_profiles WHERE key = ?", (clean_key,)).fetchone()
        if row is None:
            return False
        if bool(row["builtin"]):
            raise ValueError("内置核心 Agent 不可删除（可修改提示词或调整工具/技能绑定）")
        conn.execute("DELETE FROM agent_prompt_versions WHERE agent_key = ?", (clean_key,))
        conn.execute("DELETE FROM agent_profiles WHERE key = ?", (clean_key,))
        conn.commit()
        return True
    finally:
        conn.close()


def apply_agent_prompt_assembly(
    agent_key: str,
    base_system_prompt: str,
    *,
    skills_dir: str | Path | None = None,
    db_path: str | Path | None = None,
) -> str:
    """运行时装配入口：将基础提示词、Agent 独立提示词（prepend/append/replace）与已绑定技能包目录合成为最终 System Prompt。"""
    try:
        prof = get_agent_profile_detail(agent_key, db_path=db_path)
    except Exception:
        return base_system_prompt

    from app.fusion.skill_packages import build_bound_skills_prompt_index

    mode = prof.get("prompt_mode") or "append"
    overlay = (prof.get("custom_prompt") or "").strip()
    skills_block = build_bound_skills_prompt_index(prof.get("bound_skills") or [], skills_dir=skills_dir)

    core = base_system_prompt or ""
    if overlay:
        if mode == "replace":
            core = overlay
        elif mode == "prepend":
            core = f"{overlay}\n\n{core}".strip()
        else:
            core = f"{core}\n\n# Agent 独立定制指令\n{overlay}".strip()

    if skills_block:
        core = f"{core}\n\n{skills_block}".strip()
    return core


def filter_and_override_tools_for_agent(
    agent_key: str,
    tool_schemas: list[dict[str, Any]],
    *,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """按 Agent 装配配置过滤已禁用的内置工具，并套用工具目录中的描述/默认值覆盖。"""
    try:
        prof = get_agent_profile_detail(agent_key, db_path=db_path)
        disabled = set(prof.get("disabled_tools") or [])
    except Exception:
        disabled = set()

    overrides_map: dict[str, dict[str, Any]] = {}
    try:
        from app.tools.custom_tools import get_builtin_tool_overrides_map

        overrides_map = get_builtin_tool_overrides_map(db_path=db_path)
    except Exception:
        pass

    out: list[dict[str, Any]] = []
    for raw_t in tool_schemas:
        fn = raw_t.get("function") if isinstance(raw_t.get("function"), dict) else raw_t
        t_name = str(fn.get("name") or "")
        if not t_name or t_name in disabled:
            continue
        ov = overrides_map.get(t_name)
        if ov and not ov.get("enabled", True):
            continue
        if ov and (ov.get("custom_description") or ov.get("param_defaults")):
            cloned = json.loads(json.dumps(raw_t, ensure_ascii=False))
            c_fn = cloned.get("function") if isinstance(cloned.get("function"), dict) else cloned
            if ov.get("custom_description"):
                c_fn["description"] = str(ov["custom_description"])[:300]
            p_defs = ov.get("param_defaults") or {}
            props = ((c_fn.get("parameters") or {}).get("properties")) if isinstance(c_fn.get("parameters"), dict) else None
            if isinstance(props, dict) and isinstance(p_defs, dict):
                for pk, pv in p_defs.items():
                    if pk in props and isinstance(props[pk], dict) and pv is not None and pv != "":
                        props[pk]["default"] = pv
            out.append(cloned)
        else:
            out.append(raw_t)
    return out


def inspect_agent_assembly_chain(
    agent_key: str,
    *,
    skills_dir: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """生成只读「全链路装配视图（Gate Flow）」数据，确保投影与真实运行时装配同源。"""
    prof = get_agent_profile_detail(agent_key, db_path=db_path)
    from app.fusion.skill_packages import build_bound_skills_prompt_index, list_skill_packages
    from app.tools.custom_tools import list_custom_tools, list_unified_tool_catalog
    from app.tools.mcp_client import list_mcp_servers

    all_skills = list_skill_packages(skills_dir=skills_dir, db_path=db_path)["items"]
    bound_skill_set = set(prof.get("bound_skills") or [])
    active_skills = [s for s in all_skills if s["name"] in bound_skill_set]
    excluded_skills = [s["name"] for s in all_skills if s["name"] not in bound_skill_set]

    all_mcps = list_mcp_servers(enabled_only=False, db_path=db_path)
    raw_mcps = prof.get("bound_mcps") or []
    active_mcps = [m for m in all_mcps if m["enabled"] and ("*" in raw_mcps or m["id"] in raw_mcps)]
    excluded_mcps = [m["name"] for m in all_mcps if m not in active_mcps]

    unified_tools = list_unified_tool_catalog(db_path=db_path)
    disabled_set = set(prof.get("disabled_tools") or [])
    raw_custom = prof.get("custom_tools") or []
    active_tools: list[dict[str, Any]] = []
    excluded_tools: list[str] = []
    for t in unified_tools:
        if t["source"] == "builtin":
            if t["enabled"] and t["name"] not in disabled_set:
                active_tools.append({"name": t["name"], "category": t["category"], "source": "builtin"})
            else:
                excluded_tools.append(t["name"])
        else:
            raw_n = t["name"][len("custom_") :] if t["name"].startswith("custom_") else t["name"]
            if t["enabled"] and ("*" in raw_custom or raw_n in raw_custom or t["name"] in raw_custom):
                active_tools.append({"name": t["name"], "category": "自定义工具", "source": "custom"})
            else:
                excluded_tools.append(t["name"])

    skills_idx_text = build_bound_skills_prompt_index(list(bound_skill_set), skills_dir=skills_dir)
    overlay_text = (prof.get("custom_prompt") or "").strip()
    mode = prof.get("prompt_mode") or "append"

    segments = [
        {
            "id": "base_core",
            "title": "1. 角色内核提示词 (Base Role Kernel)",
            "source": "builtin_code" if prof["builtin"] else "custom_agent",
            "editable": not prof["builtin"],
            "gated": mode == "replace" and bool(overlay_text),
            "status": "replaced" if (mode == "replace" and bool(overlay_text)) else "active",
            "chars": 0 if (mode == "replace" and bool(overlay_text)) else 1850,
            "preview": prof["base_prompt_summary"],
        },
        {
            "id": "custom_overlay",
            "title": f"2. Agent 独立定制提示词 (mode={mode})",
            "source": "agent_profile",
            "editable": True,
            "gated": not bool(overlay_text),
            "status": "active" if overlay_text else "empty_passthrough",
            "chars": len(overlay_text),
            "preview": overlay_text[:360] if overlay_text else "（未配置独立提示词，原样透传角色内核）",
        },
        {
            "id": "skills_index",
            "title": f"3. 渐进式技能包目录注入 ({len(active_skills)} 个已绑定 Skill)",
            "source": "skill_packages",
            "editable": True,
            "gated": len(active_skills) == 0,
            "status": "active" if active_skills else "gated_empty",
            "chars": len(skills_idx_text),
            "preview": skills_idx_text[:360] if skills_idx_text else "（未绑定技能包，零额外 Token 开销）",
        },
        {
            "id": "terminal_guard_tail",
            "title": "4. 代码硬边界尾段 (TERMINAL: Program Profile + 证据防伪 + 护栏)",
            "source": "hardcoded_safety_tail",
            "editable": False,
            "gated": False,
            "status": "enforced",
            "chars": 620,
            "preview": "不可被 replace 覆盖：强制执行任务 allowed_hosts、RPS 限速、ToolOutputLedger 逐字回验与三层高危命令拦截。",
        },
    ]
    total_chars = sum(int(s["chars"]) for s in segments)

    return {
        "agent": prof,
        "llm_resolution": {
            "model_override": prof["llm_model_override"] or "跟随角色路由 / 全局主力模型",
            "reasoning_effort": prof["reasoning_effort"] or "default",
            "max_turns": prof["max_turns"] or "自适应默认轮数",
            "timeout_sec": prof["timeout_sec"],
        },
        "segments": segments,
        "estimated_prompt_chars": total_chars,
        "estimated_prompt_tokens": max(1, total_chars // 3),
        "active_skills": [{"name": s["name"], "title": s["title"], "calls": s["calls"]} for s in active_skills],
        "active_mcps": [{"id": m["id"], "name": m["name"], "transport": m["transport"], "tools_count": m["tools_count"]} for m in active_mcps],
        "active_tools": active_tools,
        "excluded": {
            "skills": excluded_skills,
            "mcps": excluded_mcps,
            "tools": excluded_tools,
        },
    }
