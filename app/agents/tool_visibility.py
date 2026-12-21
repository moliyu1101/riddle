"""工具可见性裁剪（BM25 检索 + deferred tools）。

默认关闭（``RIDDLE_TOOL_VISIBILITY_LIMIT=0``）；设为 >0 时每轮仅注入核心工具 + BM25 命中的 top 工具，
其余进入 deferred 列表；``search_tools`` 可检索全部工具并把命中工具解锁到下一轮可见集合。
"""
from __future__ import annotations

import math
import os
import re
from collections import Counter
from typing import Any

_ASCII_RE = re.compile(r"[a-z0-9_]+")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")

_CORE_TOOLS = frozenset({
    "http_request", "run_shell", "sandbox_python", "submit_finding", "finish", "update_notes", "update_cognition",
    "upsert_assets", "record_fact", "read_skill", "search_tools", "session_login", "session_set",
    "oob_generate_token", "oob_check", "capture_evidence", "blackboard_query",
})

_SEARCH_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "search_tools",
        "description": "按关键词检索所有可用工具（BM25），返回匹配工具名称与用途；命中的工具将在下一轮解锁可调用。",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "要检索的能力关键词，如 sqlmap / 上传 / 反序列化 / k8s"}},
            "required": ["query"],
        },
    },
}


def tokenize(text: str) -> list[str]:
    """中英混合分词：ASCII 单词（转小写） + 中文单字与二元组。"""
    s = str(text or "").lower()
    tokens = _ASCII_RE.findall(s)
    for seg in _CJK_RE.findall(s):
        tokens.extend(seg)
        tokens.extend(seg[i:i + 2] for i in range(len(seg) - 1))
    return tokens


def _name(tool: dict[str, Any]) -> str:
    fn = tool.get("function") if isinstance(tool, dict) else None
    return str((fn or {}).get("name") or tool.get("name") or "") if isinstance(tool, dict) else ""


def _desc(tool: dict[str, Any]) -> str:
    fn = tool.get("function") if isinstance(tool, dict) else None
    return str((fn or {}).get("description") or tool.get("description") or "")


def _tool_text(tool: dict[str, Any]) -> str:
    fn = tool.get("function") if isinstance(tool, dict) else None
    fn = fn if isinstance(fn, dict) else {}
    params = (fn.get("parameters") or {}).get("properties") if isinstance(fn.get("parameters"), dict) else {}
    pnames = " ".join(params.keys()) if isinstance(params, dict) else ""
    return f"{_name(tool)} {_desc(tool)} {pnames}"


def bm25_scores(query_tokens: list[str], docs: list[list[str]], *, k1: float = 1.5, b: float = 0.75) -> list[float]:
    n = len(docs)
    if not n:
        return []
    if not query_tokens:
        return [0.0] * n
    df: Counter[str] = Counter()
    for d in docs:
        for tok in set(d):
            df[tok] += 1
    avgdl = sum(len(d) for d in docs) / max(1, n) or 1.0
    q_terms = set(query_tokens)
    scores: list[float] = []
    for d in docs:
        tf = Counter(d)
        dl = len(d) or 1
        score = 0.0
        for term in q_terms:
            if tf.get(term, 0) <= 0:
                continue
            idf = math.log(1.0 + (n - df[term] + 0.5) / (df[term] + 0.5))
            denom = tf[term] + k1 * (1.0 - b + b * dl / avgdl)
            score += idf * (tf[term] * (k1 + 1.0)) / denom
        scores.append(score)
    return scores


def split_tools(
    tools: list[dict[str, Any]], *, query_text: str = "", unlocked: set[str] | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """返回 {visible, deferred, limit}；limit<=0 时原样返回。"""
    if limit is None:
        try:
            limit = int(os.environ.get("RIDDLE_TOOL_VISIBILITY_LIMIT", "24") or 0)
        except Exception:
            limit = 24
    tool_list = list(tools or [])
    if limit is None or int(limit) <= 0 or len(tool_list) <= int(limit):
        return {"visible": tool_list, "deferred": [], "limit": int(limit or 0), "enabled": False}
    unlocked_set = {str(x) for x in (unlocked or set())}
    core = [t for t in tool_list if _name(t) in _CORE_TOOLS]
    others = [t for t in tool_list if _name(t) not in _CORE_TOOLS]
    q_tokens = tokenize(query_text)
    scores = bm25_scores(q_tokens, [tokenize(_tool_text(t)) for t in others]) if others else []
    ranked = sorted(zip(others, scores), key=lambda x: -x[1])

    visible: list[dict[str, Any]] = []
    chosen: set[str] = set()
    for t in core:
        n = _name(t)
        if n not in chosen:
            visible.append(t)
            chosen.add(n)
    already_has_search = any(_name(t) == "search_tools" for t in tool_list)
    cap = max(int(limit) - (0 if already_has_search else 1), len(visible))
    for t, _s in ranked:
        if len(visible) >= cap:
            break
        n = _name(t)
        if n and n not in chosen:
            visible.append(t)
            chosen.add(n)
    # 已解锁工具强制可见（即使超出上限）
    for t in others:
        n = _name(t)
        if n in unlocked_set and n not in chosen:
            visible.append(t)
            chosen.add(n)
    if not any(_name(t) == "search_tools" for t in visible):
        visible.append(dict(_SEARCH_TOOL_SCHEMA))
    deferred = [
        {"name": _name(t), "description": _desc(t)[:200]}
        for t in others
        if _name(t) not in chosen and _name(t) != "search_tools"
    ]
    return {"visible": visible, "deferred": deferred, "limit": int(limit), "enabled": True}


def apply_tool_visibility(
    tools: list[dict[str, Any]], *, query_text: str = "", unlocked: set[str] | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """供 worker 每轮调用：返回裁剪后的工具列表（默认关闭时原样返回）。"""
    return split_tools(tools, query_text=query_text, unlocked=unlocked, limit=limit)["visible"]


def search_tools(all_tools: list[dict[str, Any]], query: str, *, limit: int = 6) -> dict[str, Any]:
    """BM25 检索全部工具，返回匹配名称与用途（供 search_tools 元工具调用）。"""
    tools = list(all_tools or [])
    q_tokens = tokenize(query)
    if not tools or not q_tokens:
        return {"ok": False, "error": "query 不能为空或工具列表为空", "matched": [], "count": 0}
    scores = bm25_scores(q_tokens, [tokenize(_tool_text(t)) for t in tools])
    ranked = sorted(zip(tools, scores), key=lambda x: -x[1])
    matched = [
        {"name": _name(t), "description": _desc(t)[:200], "score": round(float(s), 3)}
        for t, s in ranked
        if s > 0
    ][: max(1, min(int(limit or 6), 20))]
    return {"ok": True, "query": query, "matched": matched, "count": len(matched)}
