"""任务级 + 意图级双层 Token & USD 成本预算网关，以及跨任务双向 Reflection 失败经验库。

核心机制：
1. 双层计量（Task 级 + ExplorationIntent 级）：自动核算 Prompt / Completion / Cache-Hit Tokens 与美元成本；
2. 80% 预警降级收敛（`economy_converge`）：达到阈值（默认 0.80）时自动切换轻量高性价比模型（`economy_model`）并注入收敛指令；
3. 100% 诚实终态收尾（`exhausted`）：达到任一硬上限时优雅终止当前意图/暂停新增派单，完整保留已获取证据与反思，绝不硬杀丢洞；
4. 持久化双向 Reflection 记忆库（`reflection_entries`）：按域名/根域与评估维度沉淀死胡同、WAF 拦截特征与有效突破口，跨任务复用。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import contextlib
import contextvars
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.db.session import DB_PATH
from app.fusion.scope_guard import normalize_host

CURRENT_INTENT_ID: contextvars.ContextVar[str] = contextvars.ContextVar("riddle_current_intent_id", default="")
CURRENT_ECONOMY_MODEL: contextvars.ContextVar[str] = contextvars.ContextVar("riddle_current_economy_model", default="")

# 主流大模型每百万 Token 参考单价（USD / 1M tokens）：(input_usd, output_usd)
MODEL_PRICING_PER_1M: tuple[tuple[tuple[str, ...], tuple[float, float]], ...] = (
    (("deepseek-reasoner", "deepseek-r1"), (0.55, 2.19)),
    (("deepseek-chat", "deepseek-v3", "deepseek"), (0.27, 1.10)),
    (("gpt-4o-mini", "gpt-4.1-mini", "gpt-4.1-nano"), (0.15, 0.60)),
    (("o3-mini", "o4-mini", "o1-mini"), (1.10, 4.40)),
    (("gpt-4o", "gpt-4.1", "gpt-4"), (2.50, 10.00)),
    (("claude-3-5-haiku", "claude-3-haiku", "haiku"), (0.80, 4.00)),
    (("claude-3-7-sonnet", "claude-3-5-sonnet", "claude-sonnet", "sonnet", "claude"), (3.00, 15.00)),
    (("qwen-turbo", "qwen2.5-7b", "qwen-flash"), (0.10, 0.30)),
    (("qwen-plus", "qwen-coder"), (0.40, 1.20)),
    (("qwen-max", "qwq"), (1.60, 6.40)),
    (("glm-4-flash", "glm-4-air"), (0.10, 0.30)),
    (("glm-4", "glm-z1", "chatglm"), (0.70, 2.10)),
    (("kimi", "moonshot"), (0.80, 2.40)),
    (("gemini-2.5-flash", "gemini-2.0-flash", "gemini-flash"), (0.15, 0.60)),
    (("gemini-2.5-pro", "gemini-1.5-pro", "gemini"), (1.25, 5.00)),
)
DEFAULT_PRICING_PER_1M = (0.50, 1.80)

_DB_LOCK = threading.Lock()
_INITIALIZED_DBS: set[str] = set()


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def _extract_root_domain(host: str) -> str:
    h = normalize_host(host) or (host or "").strip().lower()
    if not h or h.replace(".", "").isdigit():
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return h
    if h.endswith((".com.cn", ".edu.cn", ".gov.cn", ".org.cn", ".net.cn")) and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@contextlib.contextmanager
def bind_intent_usage_context(intent_id: str) -> Iterator[None]:
    tok = CURRENT_INTENT_ID.set(str(intent_id or "").strip())
    try:
        yield
    finally:
        CURRENT_INTENT_ID.reset(tok)


def get_current_intent_id() -> str:
    return CURRENT_INTENT_ID.get() or ""


def ensure_budget_and_reflection_schema(db_path: str | Path | None = None) -> str:
    target = _resolve_db_path(db_path)
    if target in _INITIALIZED_DBS:
        return target
    with _DB_LOCK:
        if target in _INITIALIZED_DBS:
            return target
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        conn = _gateway_connect(target, timeout=8.0)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS budget_policies (
                    task_id TEXT PRIMARY KEY,
                    max_task_tokens INTEGER NOT NULL DEFAULT 0,
                    max_task_usd REAL NOT NULL DEFAULT 0.0,
                    max_intent_tokens INTEGER NOT NULL DEFAULT 0,
                    max_intent_usd REAL NOT NULL DEFAULT 0.0,
                    warn_ratio REAL NOT NULL DEFAULT 0.80,
                    economy_model TEXT NOT NULL DEFAULT '',
                    input_usd_per_1m REAL NOT NULL DEFAULT 0.0,
                    output_usd_per_1m REAL NOT NULL DEFAULT 0.0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS budget_usage_ledger (
                    scope_key TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL DEFAULT '',
                    scope_type TEXT NOT NULL DEFAULT 'task',
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_hit_tokens INTEGER NOT NULL DEFAULT 0,
                    total_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    requests INTEGER NOT NULL DEFAULT 0,
                    last_model TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_budget_ledger_task
                    ON budget_usage_ledger(task_id, scope_type);

                CREATE TABLE IF NOT EXISTS reflection_entries (
                    id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    root_domain TEXT NOT NULL DEFAULT '',
                    dimension TEXT NOT NULL DEFAULT '',
                    terminal_state TEXT NOT NULL DEFAULT 'done',
                    failure_kind TEXT NOT NULL DEFAULT '',
                    block_count INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    dead_ends TEXT NOT NULL DEFAULT '[]',
                    confirmed_facts TEXT NOT NULL DEFAULT '[]',
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_reflection_entries_lookup
                    ON reflection_entries(root_domain, host, dimension, created_at DESC);
                CREATE INDEX IF NOT EXISTS ix_reflection_entries_task
                    ON reflection_entries(task_id, created_at DESC);
                """
            )
            conn.commit()
            _INITIALIZED_DBS.add(target)
        finally:
            conn.close()
    return target


def resolve_model_pricing(
    model: str,
    *,
    custom_input_per_1m: float = 0.0,
    custom_output_per_1m: float = 0.0,
) -> tuple[float, float]:
    if custom_input_per_1m > 0 or custom_output_per_1m > 0:
        in_p = custom_input_per_1m if custom_input_per_1m > 0 else DEFAULT_PRICING_PER_1M[0]
        out_p = custom_output_per_1m if custom_output_per_1m > 0 else DEFAULT_PRICING_PER_1M[1]
        return (in_p, out_p)
    low = (model or "").strip().lower()
    for keys, rates in MODEL_PRICING_PER_1M:
        if any(k in low for k in keys):
            return rates
    return DEFAULT_PRICING_PER_1M


def estimate_usd_cost(
    model: str,
    *,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    cache_hit_tokens: int = 0,
    custom_input_per_1m: float = 0.0,
    custom_output_per_1m: float = 0.0,
) -> float:
    in_rate, out_rate = resolve_model_pricing(
        model,
        custom_input_per_1m=custom_input_per_1m,
        custom_output_per_1m=custom_output_per_1m,
    )
    p_tok = max(0, int(prompt_tokens or 0))
    c_tok = max(0, int(completion_tokens or 0))
    hit_tok = min(p_tok, max(0, int(cache_hit_tokens or 0)))
    miss_tok = max(0, p_tok - hit_tok)
    # 缓存命中按 25% 输入单价折算
    usd = (miss_tok * in_rate + hit_tok * (in_rate * 0.25) + c_tok * out_rate) / 1_000_000.0
    return round(usd, 6)


def normalize_budget_policy(raw: dict[str, Any] | None) -> dict[str, Any]:
    d = raw if isinstance(raw, dict) else {}
    try:
        max_task_tokens = max(0, int(d.get("max_task_tokens") or 0))
    except (TypeError, ValueError):
        max_task_tokens = 0
    try:
        max_task_usd = round(max(0.0, float(d.get("max_task_usd") or 0.0)), 4)
    except (TypeError, ValueError):
        max_task_usd = 0.0
    try:
        max_intent_tokens = max(0, int(d.get("max_intent_tokens") or 0))
    except (TypeError, ValueError):
        max_intent_tokens = 0
    try:
        max_intent_usd = round(max(0.0, float(d.get("max_intent_usd") or 0.0)), 4)
    except (TypeError, ValueError):
        max_intent_usd = 0.0
    try:
        warn_ratio = float(d.get("warn_ratio") if d.get("warn_ratio") is not None else 0.80)
        warn_ratio = round(max(0.50, min(warn_ratio, 0.98)), 2)
    except (TypeError, ValueError):
        warn_ratio = 0.80
    try:
        in_per_1m = round(max(0.0, float(d.get("input_usd_per_1m") or 0.0)), 4)
    except (TypeError, ValueError):
        in_per_1m = 0.0
    try:
        out_per_1m = round(max(0.0, float(d.get("output_usd_per_1m") or 0.0)), 4)
    except (TypeError, ValueError):
        out_per_1m = 0.0

    return {
        "max_task_tokens": max_task_tokens,
        "max_task_usd": max_task_usd,
        "max_intent_tokens": max_intent_tokens,
        "max_intent_usd": max_intent_usd,
        "warn_ratio": warn_ratio,
        "economy_model": str(d.get("economy_model") or "").strip()[:120],
        "input_usd_per_1m": in_per_1m,
        "output_usd_per_1m": out_per_1m,
    }


def upsert_task_budget_policy(
    task_id: str,
    policy: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    if not task_id:
        raise ValueError("task_id 不能为空")
    norm = normalize_budget_policy(policy)
    target_db = ensure_budget_and_reflection_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = _gateway_connect(target_db, timeout=6.0)
    try:
        conn.execute(
            """
            INSERT INTO budget_policies (
                task_id, max_task_tokens, max_task_usd, max_intent_tokens, max_intent_usd,
                warn_ratio, economy_model, input_usd_per_1m, output_usd_per_1m, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                max_task_tokens = excluded.max_task_tokens,
                max_task_usd = excluded.max_task_usd,
                max_intent_tokens = excluded.max_intent_tokens,
                max_intent_usd = excluded.max_intent_usd,
                warn_ratio = excluded.warn_ratio,
                economy_model = excluded.economy_model,
                input_usd_per_1m = excluded.input_usd_per_1m,
                output_usd_per_1m = excluded.output_usd_per_1m,
                updated_at = excluded.updated_at
            """,
            (
                task_id,
                norm["max_task_tokens"],
                norm["max_task_usd"],
                norm["max_intent_tokens"],
                norm["max_intent_usd"],
                norm["warn_ratio"],
                norm["economy_model"],
                norm["input_usd_per_1m"],
                norm["output_usd_per_1m"],
                now_iso,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return {"task_id": task_id, **norm, "updated_at": now_iso}


def get_task_budget_policy(
    task_id: str,
    *,
    program_profile: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    prof_budget = {}
    if isinstance(program_profile, dict) and isinstance(program_profile.get("budget"), dict):
        prof_budget = dict(program_profile["budget"])

    if not task_id:
        return normalize_budget_policy(prof_budget)

    target_db = ensure_budget_and_reflection_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM budget_policies WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            return normalize_budget_policy(prof_budget)
        merged = dict(prof_budget)
        for k in (
            "max_task_tokens",
            "max_task_usd",
            "max_intent_tokens",
            "max_intent_usd",
            "warn_ratio",
            "economy_model",
            "input_usd_per_1m",
            "output_usd_per_1m",
        ):
            merged[k] = row[k]
        return normalize_budget_policy(merged)
    finally:
        conn.close()


def record_budget_usage(
    task_id: str | None,
    model: str,
    *,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    total_tokens: int = 0,
    cache_hit_tokens: int = 0,
    intent_id: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    if not task_id:
        return None
    eff_intent = (intent_id or get_current_intent_id() or "").strip()
    p_tok = max(0, int(prompt_tokens or 0))
    c_tok = max(0, int(completion_tokens or 0))
    tot_tok = max(0, int(total_tokens or 0)) or (p_tok + c_tok)
    hit_tok = max(0, int(cache_hit_tokens or 0))

    policy = get_task_budget_policy(task_id, db_path=db_path)
    delta_usd = estimate_usd_cost(
        model,
        prompt_tokens=p_tok,
        completion_tokens=c_tok,
        cache_hit_tokens=hit_tok,
        custom_input_per_1m=policy["input_usd_per_1m"],
        custom_output_per_1m=policy["output_usd_per_1m"],
    )

    target_db = ensure_budget_and_reflection_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    scopes = [("task", f"task:{task_id}", "")]
    if eff_intent:
        scopes.append(("intent", f"intent:{task_id}:{eff_intent}", eff_intent))

    conn = _gateway_connect(target_db, timeout=6.0)
    try:
        for stype, skey, iid in scopes:
            conn.execute(
                """
                INSERT INTO budget_usage_ledger (
                    scope_key, task_id, intent_id, scope_type,
                    prompt_tokens, completion_tokens, cache_hit_tokens, total_tokens,
                    cost_usd, requests, last_model, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    prompt_tokens = budget_usage_ledger.prompt_tokens + excluded.prompt_tokens,
                    completion_tokens = budget_usage_ledger.completion_tokens + excluded.completion_tokens,
                    cache_hit_tokens = budget_usage_ledger.cache_hit_tokens + excluded.cache_hit_tokens,
                    total_tokens = budget_usage_ledger.total_tokens + excluded.total_tokens,
                    cost_usd = ROUND(budget_usage_ledger.cost_usd + excluded.cost_usd, 6),
                    requests = budget_usage_ledger.requests + 1,
                    last_model = excluded.last_model,
                    updated_at = excluded.updated_at
                """,
                (skey, task_id, iid, stype, p_tok, c_tok, hit_tok, tot_tok, delta_usd, model or "", now_iso),
            )
        conn.commit()
    finally:
        conn.close()

    return {
        "task_id": task_id,
        "intent_id": eff_intent,
        "delta_tokens": tot_tok,
        "delta_usd": delta_usd,
    }


def _empty_usage_row() -> dict[str, Any]:
    return {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cache_hit_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
        "requests": 0,
        "last_model": "",
        "updated_at": "",
    }


def get_budget_status(
    task_id: str,
    *,
    intent_id: str = "",
    program_profile: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    policy = get_task_budget_policy(task_id, program_profile=program_profile, db_path=db_path)
    if not task_id:
        return {
            "task_id": "",
            "policy": policy,
            "task_usage": _empty_usage_row(),
            "intent_usage": _empty_usage_row(),
            "intents_breakdown": [],
        }

    target_db = ensure_budget_and_reflection_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM budget_usage_ledger WHERE task_id = ? ORDER BY cost_usd DESC, total_tokens DESC",
            (task_id,),
        ).fetchall()
        task_usage = _empty_usage_row()
        intent_usage = _empty_usage_row()
        intents_breakdown: list[dict[str, Any]] = []
        for r in rows:
            item = {
                "intent_id": str(r["intent_id"] or ""),
                "prompt_tokens": int(r["prompt_tokens"] or 0),
                "completion_tokens": int(r["completion_tokens"] or 0),
                "cache_hit_tokens": int(r["cache_hit_tokens"] or 0),
                "total_tokens": int(r["total_tokens"] or 0),
                "cost_usd": round(float(r["cost_usd"] or 0.0), 6),
                "requests": int(r["requests"] or 0),
                "last_model": str(r["last_model"] or ""),
                "updated_at": str(r["updated_at"] or ""),
            }
            if r["scope_type"] == "task":
                task_usage = item
            elif r["scope_type"] == "intent":
                intents_breakdown.append(item)
                if intent_id and item["intent_id"] == intent_id:
                    intent_usage = item

        return {
            "task_id": task_id,
            "policy": policy,
            "task_usage": task_usage,
            "intent_usage": intent_usage,
            "intents_breakdown": intents_breakdown[:50],
        }
    finally:
        conn.close()


def evaluate_budget_gate(
    task_id: str,
    *,
    intent_id: str = "",
    program_profile: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """评估当前任务与意图所处的预算水位：normal / economy_converge (>=warn_ratio) / exhausted (>=100%)。"""
    st = get_budget_status(task_id, intent_id=intent_id, program_profile=program_profile, db_path=db_path)
    pol = st["policy"]
    tu = st["task_usage"]
    iu = st["intent_usage"]

    ratios: list[tuple[str, float, str]] = []
    if pol["max_task_tokens"] > 0:
        r = tu["total_tokens"] / pol["max_task_tokens"]
        ratios.append(("task_tokens", r, f"任务 Token {tu['total_tokens']}/{pol['max_task_tokens']}"))
    if pol["max_task_usd"] > 0:
        r = tu["cost_usd"] / pol["max_task_usd"]
        ratios.append(("task_usd", r, f"任务成本 ${tu['cost_usd']:.4f}/${pol['max_task_usd']:.4f}"))
    if intent_id and pol["max_intent_tokens"] > 0:
        r = iu["total_tokens"] / pol["max_intent_tokens"]
        ratios.append(("intent_tokens", r, f"意图 Token {iu['total_tokens']}/{pol['max_intent_tokens']}"))
    if intent_id and pol["max_intent_usd"] > 0:
        r = iu["cost_usd"] / pol["max_intent_usd"]
        ratios.append(("intent_usd", r, f"意图成本 ${iu['cost_usd']:.4f}/${pol['max_intent_usd']:.4f}"))

    if not ratios:
        return {
            "tier": "normal",
            "allow_continue": True,
            "usage_ratio": 0.0,
            "limiting_dimension": "none",
            "economy_model": "",
            "nudge_prompt": "",
            "stop_reason": "",
            "status": st,
        }

    lim_dim, max_ratio, detail = max(ratios, key=lambda x: x[1])
    max_ratio = round(max_ratio, 4)
    warn_ratio = float(pol["warn_ratio"] or 0.80)

    if max_ratio >= 1.0:
        return {
            "tier": "exhausted",
            "allow_continue": False,
            "usage_ratio": max_ratio,
            "limiting_dimension": lim_dim,
            "economy_model": pol["economy_model"],
            "nudge_prompt": "",
            "stop_reason": f"成本预算网关达到 100% 硬上限（{detail}），已触发诚实终态收敛，保留全部已取证成果与反思。",
            "status": st,
        }

    if max_ratio >= warn_ratio:
        eco_model = pol["economy_model"]
        model_note = f"并已自动切换至轻量收敛模型 `{eco_model}`" if eco_model else ""
        nudge = (
            f"# ⚠️ 成本预算 80% 收敛预警（当前消耗 {int(max_ratio * 100)}% · {detail}）\n"
            f"系统已进入经济收敛模式{model_note}。请立即停止广撒网枚举与低概率盲测：\n"
            "1. 若已有明确漏洞实锤，立即调用 `submit_finding` 提交并 `finish(verdict='found')`；\n"
            "2. 若仅剩最后 1 个高确定性验证动作，执行最小请求闭环后立即 `finish`；\n"
            "3. 无明确突破口请直接更新 `update_cognition(slot='excluded', ...)` 并 `finish(verdict='no_vuln')`。"
        )
        return {
            "tier": "economy_converge",
            "allow_continue": True,
            "usage_ratio": max_ratio,
            "limiting_dimension": lim_dim,
            "economy_model": eco_model,
            "nudge_prompt": nudge,
            "stop_reason": "",
            "status": st,
        }

    return {
        "tier": "normal",
        "allow_continue": True,
        "usage_ratio": max_ratio,
        "limiting_dimension": lim_dim,
        "economy_model": "",
        "nudge_prompt": "",
        "stop_reason": "",
        "status": st,
    }


def record_reflection_entry(
    *,
    task_id: str,
    intent_id: str = "",
    host: str = "",
    dimension: str = "",
    terminal_state: str = "done",
    failure_kind: str = "",
    block_count: int = 0,
    findings_count: int = 0,
    dead_ends: list[str] | None = None,
    confirmed_facts: list[str] | None = None,
    summary: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """将意图终态反思结构化落盘至 `reflection_entries`，支持同任务与跨任务负向经验检索。"""
    target_db = ensure_budget_and_reflection_schema(db_path)
    norm_h = normalize_host(host) or (host or "").strip()
    root_d = _extract_root_domain(norm_h)
    entry_id = uuid.uuid4().hex[:16]
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_dead = [str(x).strip()[:240] for x in (dead_ends or []) if str(x).strip()][:12]
    clean_facts = [str(x).strip()[:240] for x in (confirmed_facts or []) if str(x).strip()][:12]
    clean_sum = (summary or "").strip()[:800]

    conn = _gateway_connect(target_db, timeout=6.0)
    try:
        conn.execute(
            """
            INSERT INTO reflection_entries (
                id, task_id, intent_id, host, root_domain, dimension,
                terminal_state, failure_kind, block_count, findings_count,
                dead_ends, confirmed_facts, summary, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                task_id or "",
                intent_id or "",
                norm_h[:255],
                root_d[:255],
                (dimension or "recon")[:40],
                (terminal_state or "done")[:24],
                (failure_kind or "")[:40],
                max(0, int(block_count or 0)),
                max(0, int(findings_count or 0)),
                json.dumps(clean_dead, ensure_ascii=False),
                json.dumps(clean_facts, ensure_ascii=False),
                clean_sum,
                now_iso,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "id": entry_id,
        "task_id": task_id,
        "intent_id": intent_id,
        "host": norm_h,
        "root_domain": root_d,
        "dimension": dimension,
        "terminal_state": terminal_state,
        "failure_kind": failure_kind,
        "block_count": max(0, int(block_count or 0)),
        "findings_count": max(0, int(findings_count or 0)),
        "dead_ends": clean_dead,
        "confirmed_facts": clean_facts,
        "summary": clean_sum,
        "created_at": now_iso,
    }


def query_reflection_entries(
    *,
    task_id: str = "",
    exclude_task_id: str = "",
    host: str = "",
    root_domain: str = "",
    dimension: str = "",
    terminal_state: str = "",
    limit: int = 25,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    target_db = ensure_budget_and_reflection_schema(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if task_id:
        clauses.append("task_id = ?")
        params.append(task_id)
    if exclude_task_id:
        clauses.append("task_id != ?")
        params.append(exclude_task_id)
    if host:
        nh = normalize_host(host) or host.strip()
        clauses.append("(host = ? OR root_domain = ?)")
        params.extend([nh, _extract_root_domain(nh)])
    elif root_domain:
        clauses.append("root_domain = ?")
        params.append(root_domain.strip().lower())
    if dimension:
        clauses.append("dimension = ?")
        params.append(dimension.strip().lower())
    if terminal_state:
        clauses.append("terminal_state = ?")
        params.append(terminal_state.strip().lower())

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    lim = max(1, min(int(limit or 25), 100))

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            f"SELECT * FROM reflection_entries {where_sql} ORDER BY created_at DESC LIMIT ?",
            [*params, lim],
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                dead = json.loads(r["dead_ends"] or "[]")
            except Exception:
                dead = []
            try:
                facts = json.loads(r["confirmed_facts"] or "[]")
            except Exception:
                facts = []
            out.append({
                "id": str(r["id"]),
                "task_id": str(r["task_id"]),
                "intent_id": str(r["intent_id"]),
                "host": str(r["host"]),
                "root_domain": str(r["root_domain"]),
                "dimension": str(r["dimension"]),
                "terminal_state": str(r["terminal_state"]),
                "failure_kind": str(r["failure_kind"]),
                "block_count": int(r["block_count"] or 0),
                "findings_count": int(r["findings_count"] or 0),
                "dead_ends": dead if isinstance(dead, list) else [],
                "confirmed_facts": facts if isinstance(facts, list) else [],
                "summary": str(r["summary"]),
                "created_at": str(r["created_at"]),
            })
        return out
    finally:
        conn.close()
