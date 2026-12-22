"""三层上下文预算引擎（Index / Summary / Raw）与探索图冷热节点 Digest 归档压缩。

设计契约：
1. Discipline 层（永不折叠/截断）：Program Profile 硬护栏、多角色凭据索引、当前意图核心指令；
2. Index 层（严格字节上限 <= 3 KB / 3,072 Bytes）：候选入口、二维覆盖率摘要与缺口索引、意图/漏洞计数、冷图 Digest 指针；
3. Summary 层（严格字节上限 <= 12 KB / 12,288 Bytes）：跨轮待办、热区已证实事实、成功/失败双向反思摘要、冷图紧凑摘要；
4. Raw 层（零常驻开销，按需拉取）：提供 `expand_graph_digest` 与 `query_sibling_traces` 原生工具按需读取原始子图与兄弟 Worker 轨迹。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH

INDEX_MAX_BYTES = 3072       # 3 KB
SUMMARY_MAX_BYTES = 12288    # 12 KB

_DB_INIT_LOCK = threading.Lock()
_INITIALIZED_DBS: set[str] = set()


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def ensure_context_digest_schema(db_path: str | Path | None = None) -> str:
    target = _resolve_db_path(db_path)
    if target in _INITIALIZED_DBS:
        return target
    with _DB_INIT_LOCK:
        if target in _INITIALIZED_DBS:
            return target
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        conn = _gateway_connect(target, timeout=8.0)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS context_digests (
                    id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    host TEXT NOT NULL DEFAULT '',
                    dimension TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    intents_count INTEGER NOT NULL DEFAULT 0,
                    facts_count INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    archived_intent_ids TEXT NOT NULL DEFAULT '[]',
                    archived_node_ids TEXT NOT NULL DEFAULT '[]',
                    raw_payload TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_context_digests_task
                    ON context_digests(task_id, created_at DESC);
                """
            )
            conn.commit()
            _INITIALIZED_DBS.add(target)
        finally:
            conn.close()
    return target


def utf8_byte_len(text: str) -> int:
    return len((text or "").encode("utf-8"))


def truncate_utf8_bytes(text: str, max_bytes: int, suffix: str = "\n…[已按上下文预算截断]") -> tuple[str, bool]:
    """按 UTF-8 字节边界安全截断文本，保证绝不切碎多字节字符且结果 <= max_bytes。"""
    raw = (text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return text or "", False
    if max_bytes <= 0:
        return "", True
    suf_bytes = suffix.encode("utf-8")
    if len(suf_bytes) >= max_bytes:
        return raw[:max_bytes].decode("utf-8", errors="ignore"), True
    budget = max_bytes - len(suf_bytes)
    clipped = raw[:budget].decode("utf-8", errors="ignore")
    # 尽量在换行处收口，保持结构化列表可读性
    last_nl = clipped.rfind("\n")
    if last_nl >= int(len(clipped) * 0.65):
        clipped = clipped[:last_nl]
    return clipped + suffix, True


# 纪律/人工指令类消息永不折叠（与 Planner 的 Discipline 层同一原则）
_WORKER_DISCIPLINE_MARKERS = (
    "# 人工实时指令", "Program Profile", "任务禁止", "授权范围", "纪律", "安全告警",
)


def enforce_worker_context_budget(
    messages: list[dict[str, Any]],
    *,
    summary_max_bytes: int = SUMMARY_MAX_BYTES,
    keep_recent: int = 6,
    min_keep_bytes: int = 600,
) -> list[dict[str, Any]]:
    """worker 每轮发送视图的三层字节预算（不原地修改入参）。

    - system 消息与含纪律/人工指令标记的消息永不折叠；
    - 最近 ``keep_recent`` 条消息原样保留（当前轮上下文）；
    - 其余历史消息从旧到新截断到 ``min_keep_bytes``，直到总字节 <= ``summary_max_bytes``。
    """
    if not messages:
        return []
    out: list[dict[str, Any]] = [dict(m) for m in messages]
    total = sum(utf8_byte_len(str(m.get("content") or "")) for m in out)
    if total <= summary_max_bytes:
        return out
    n = len(out)
    for i, msg in enumerate(out):
        if total <= summary_max_bytes:
            break
        if i >= n - max(1, keep_recent):
            continue
        if str(msg.get("role") or "") == "system":
            continue
        content = str(msg.get("content") or "")
        if any(marker in content for marker in _WORKER_DISCIPLINE_MARKERS):
            continue
        before = utf8_byte_len(content)
        if before <= min_keep_bytes:
            continue
        clipped, _ = truncate_utf8_bytes(content, min_keep_bytes, suffix="\n…[旧消息已按上下文预算折叠]")
        msg["content"] = clipped
        total -= before - utf8_byte_len(clipped)
    return out


def _normalize_reflection_text(raw_ref: Any) -> str:
    if isinstance(raw_ref, dict):
        return str(raw_ref.get("summary") or raw_ref.get("text") or json.dumps(raw_ref, ensure_ascii=False))
    if isinstance(raw_ref, list):
        return "；".join(str(x) for x in raw_ref if x)
    if isinstance(raw_ref, str):
        s = raw_ref.strip()
        if s.startswith(("{", '"', "[")):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, str):
                    return parsed
                if isinstance(parsed, dict):
                    return str(parsed.get("summary") or parsed.get("text") or s)
            except Exception:
                pass
        return s
    return ""


def _normalize_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return parsed
        except Exception:
            return [raw]
    return []


def compact_exploration_graph(
    task_id: str,
    *,
    hot_keep: int = 6,
    min_batch: int = 2,
    force: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """将任务内超出热窗口的历史终态意图与事实节点归档压缩为冷图 Digest 节点。

    所有原始细节完整保存在 `context_digests.raw_payload`，同时向 `fusion_graph_nodes`
    写入 `kind='digest'` 节点，供 Planner / Worker 在需要时调用 `expand_graph_digest` 无损展开。
    """
    if not task_id:
        return {"ok": False, "error": "task_id 不能为空", "created_count": 0, "digests": []}

    target_db = ensure_context_digest_schema(db_path)
    hot_keep = max(0, int(hot_keep))
    min_batch = 1 if force else max(1, int(min_batch))
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "exploration_intents" not in tables:
            return {"ok": True, "created_count": 0, "digests": [], "archived_intents": 0}

        existing_rows = conn.execute(
            "SELECT archived_intent_ids, archived_node_ids FROM context_digests WHERE task_id = ?",
            (task_id,),
        ).fetchall()
        already_archived_intents: set[str] = set()
        already_archived_nodes: set[str] = set()
        for r in existing_rows:
            for iid in _normalize_json_list(r["archived_intent_ids"]):
                already_archived_intents.add(str(iid))
            for nid in _normalize_json_list(r["archived_node_ids"]):
                already_archived_nodes.add(str(nid))

        done_intents = conn.execute(
            """
            SELECT id, host, target_url, dimension, title, hypothesis, directive,
                   state, attempt_count, result_summary, facts, reflection, created_at, updated_at
            FROM exploration_intents
            WHERE task_id = ? AND state IN ('done', 'exhausted', 'blocked', 'stopped')
            ORDER BY updated_at DESC, created_at DESC
            """,
            (task_id,),
        ).fetchall()

        # 最新 hot_keep 条保留在热区，其余未归档的进入冷压候选池
        cold_candidates = [
            row for idx, row in enumerate(done_intents)
            if idx >= hot_keep and str(row["id"]) not in already_archived_intents
        ]
        if not cold_candidates:
            return {
                "ok": True,
                "created_count": 0,
                "archived_intents": 0,
                "hot_kept": min(len(done_intents), hot_keep),
                "digests": [],
            }

        # 按 (host, dimension) 聚合成连通探索子图簇
        clusters: dict[tuple[str, str], list[sqlite3.Row]] = {}
        for row in reversed(cold_candidates):
            h = str(row["host"] or "unknown").strip() or "unknown"
            d = str(row["dimension"] or "recon").strip() or "recon"
            clusters.setdefault((h, d), []).append(row)

        fact_nodes_by_host: dict[str, list[dict[str, Any]]] = {}
        gn_cols: set[str] = set()
        if "fusion_graph_nodes" in tables:
            gn_cols = {r["name"] for r in conn.execute("PRAGMA table_info(fusion_graph_nodes)").fetchall()}
            f_rows = conn.execute(
                """
                SELECT *
                FROM fusion_graph_nodes
                WHERE task_id = ? AND kind IN ('fact', 'hint')
                ORDER BY created_at ASC
                """,
                (task_id,),
            ).fetchall()
            for fr in f_rows:
                fr_dict = dict(fr)
                fid = str(fr_dict.get("id") or "")
                if fid in already_archived_nodes:
                    continue
                pl_raw = fr_dict.get("payload")
                pl_obj = json.loads(pl_raw) if isinstance(pl_raw, str) and pl_raw.strip().startswith("{") else (pl_raw if isinstance(pl_raw, dict) else {})
                fh = str(fr_dict.get("host") or fr_dict.get("ref_id") or pl_obj.get("host") or "").strip() or "unknown"
                fact_nodes_by_host.setdefault(fh, []).append(fr_dict)

        created_digests: list[dict[str, Any]] = []
        total_archived_intents = 0

        for (host, dim), items in clusters.items():
            if len(items) < min_batch:
                continue

            digest_id = uuid.uuid4().hex[:16]
            intent_ids = [str(it["id"]) for it in items]
            all_facts: list[str] = []
            reflections: list[str] = []
            raw_intents: list[dict[str, Any]] = []
            blocked_cnt = 0

            for it in items:
                st = str(it["state"] or "")
                if st == "blocked":
                    blocked_cnt += 1
                it_facts = [str(x).strip() for x in _normalize_json_list(it["facts"]) if str(x).strip()]
                for fc in it_facts:
                    if fc not in all_facts:
                        all_facts.append(fc)
                ref_txt = _normalize_reflection_text(it["reflection"])
                if ref_txt and ref_txt not in reflections:
                    reflections.append(ref_txt)
                raw_intents.append({
                    "id": str(it["id"]),
                    "target_url": str(it["target_url"] or ""),
                    "title": str(it["title"] or ""),
                    "hypothesis": str(it["hypothesis"] or ""),
                    "directive": str(it["directive"] or ""),
                    "state": st,
                    "attempt_count": int(it["attempt_count"] or 0),
                    "result_summary": str(it["result_summary"] or ""),
                    "facts": it_facts,
                    "reflection": ref_txt,
                    "updated_at": str(it["updated_at"] or ""),
                })

            host_nodes = fact_nodes_by_host.pop(host, [])
            node_ids = [str(n["id"]) for n in host_nodes[:20]]
            for n in host_nodes[:20]:
                lbl = str(n.get("label") or "").strip()
                if lbl and lbl not in all_facts:
                    all_facts.append(lbl)

            findings_cnt = 0
            if "findings" in tables and host != "unknown":
                frow = conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE task_id = ? AND target_url LIKE ? AND status != 'superseded'",
                    (task_id, f"%{host}%"),
                ).fetchone()
                findings_cnt = int(frow["c"] or 0) if frow else 0

            title = f"[Digest:{digest_id[:8]}] {host} · {dim}（归档 {len(items)} 意图 / {len(all_facts)} 事实）"
            fact_preview = "；".join(f[:90] for f in all_facts[:4]) or "无新增高危事实"
            refl_preview = "；".join(r[:100] for r in reflections[:3]) or "常规路径已收敛"
            summary = (
                f"[digest:{digest_id}] 资产 `{host}` 维度 `{dim}` 冷归档（共 {len(items)} 条历史意图，"
                f"阻断 {blocked_cnt} 次，关联发现 {findings_cnt} 项）："
                f"关键事实=[{fact_preview}]；踩坑结论=[{refl_preview}]。"
                f"如需查看原始请求假设与完整回执请调用 expand_graph_digest(digest_id='{digest_id}')。"
            )[:900]

            raw_payload = {
                "digest_id": digest_id,
                "task_id": task_id,
                "host": host,
                "dimension": dim,
                "archived_at": now_iso,
                "intents": raw_intents,
                "graph_nodes": host_nodes[:20],
                "all_facts": all_facts,
                "all_reflections": reflections,
            }

            conn.execute(
                """
                INSERT INTO context_digests (
                    id, task_id, host, dimension, title, summary,
                    intents_count, facts_count, findings_count,
                    archived_intent_ids, archived_node_ids, raw_payload, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest_id,
                    task_id,
                    host[:255],
                    dim[:40],
                    title[:300],
                    summary,
                    len(items),
                    len(all_facts),
                    findings_cnt,
                    json.dumps(intent_ids, ensure_ascii=False),
                    json.dumps(node_ids, ensure_ascii=False),
                    json.dumps(raw_payload, ensure_ascii=False),
                    now_iso,
                ),
            )

            # 同步向双图探索层写入 digest 冷节点，便于拓扑可视化与统一检索
            if "fusion_graph_nodes" in tables:
                gnode_id = f"{task_id[:10]}_digest_{digest_id[:12]}"
                digest_payload = json.dumps(
                    {
                        "digest_id": digest_id,
                        "host": host[:255],
                        "dimension": dim,
                        "intents_count": len(items),
                        "facts_count": len(all_facts),
                        "summary": summary[:400],
                    },
                    ensure_ascii=False,
                )
                if "ref_id" in gn_cols:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO fusion_graph_nodes (
                            id, task_id, graph, kind, label, ref_id, payload, created_at
                        ) VALUES (?, ?, 'exploration', 'digest', ?, ?, ?, ?)
                        """,
                        (gnode_id, task_id, title[:250], host[:64], digest_payload, now_iso),
                    )
                else:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO fusion_graph_nodes (
                            id, task_id, graph, kind, label, host, url, severity, payload, created_at
                        ) VALUES (?, ?, 'exploration', 'digest', ?, ?, ?, 'info', ?, ?)
                        """,
                        (
                            gnode_id,
                            task_id,
                            title[:250],
                            host[:255],
                            f"https://{host}" if host != "unknown" else "",
                            digest_payload,
                            now_iso,
                        ),
                    )

            total_archived_intents += len(items)
            created_digests.append({
                "id": digest_id,
                "task_id": task_id,
                "host": host,
                "dimension": dim,
                "title": title,
                "summary": summary,
                "intents_count": len(items),
                "facts_count": len(all_facts),
                "findings_count": findings_cnt,
                "created_at": now_iso,
            })

        conn.commit()
        return {
            "ok": True,
            "created_count": len(created_digests),
            "archived_intents": total_archived_intents,
            "hot_kept": min(len(done_intents), hot_keep),
            "digests": created_digests,
        }
    finally:
        conn.close()


def list_task_digests(
    task_id: str,
    *,
    limit: int = 30,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    if not task_id:
        return []
    target_db = ensure_context_digest_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT id, task_id, host, dimension, title, summary,
                   intents_count, facts_count, findings_count,
                   archived_intent_ids, archived_node_ids, created_at
            FROM context_digests
            WHERE task_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (task_id, max(1, min(int(limit or 30), 200))),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append({
                "id": str(r["id"]),
                "task_id": str(r["task_id"]),
                "host": str(r["host"]),
                "dimension": str(r["dimension"]),
                "title": str(r["title"]),
                "summary": str(r["summary"]),
                "intents_count": int(r["intents_count"] or 0),
                "facts_count": int(r["facts_count"] or 0),
                "findings_count": int(r["findings_count"] or 0),
                "archived_intent_ids": _normalize_json_list(r["archived_intent_ids"]),
                "archived_node_ids": _normalize_json_list(r["archived_node_ids"]),
                "created_at": str(r["created_at"]),
            })
        return out
    finally:
        conn.close()


def get_archived_intent_ids(task_id: str, *, db_path: str | Path | None = None) -> set[str]:
    digests = list_task_digests(task_id, limit=200, db_path=db_path)
    out: set[str] = set()
    for d in digests:
        for iid in d.get("archived_intent_ids") or []:
            out.add(str(iid))
    return out


def expand_graph_digest_sync(
    digest_id: str,
    *,
    task_id: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Raw 层按需工具：展开指定冷图 Digest 节点，还原被压缩归档的完整意图、事实与反思明细。"""
    clean_id = (digest_id or "").strip()
    if clean_id.startswith("digest:"):
        clean_id = clean_id.split(":", 1)[1].strip()
    if "_digest_" in clean_id:
        clean_id = clean_id.rsplit("_digest_", 1)[-1].strip()
    if not clean_id:
        return {"ok": False, "error": "digest_id 不能为空"}

    target_db = ensure_context_digest_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        if task_id:
            row = conn.execute(
                "SELECT * FROM context_digests WHERE (id = ? OR id LIKE ?) AND task_id = ? LIMIT 1",
                (clean_id, f"{clean_id}%", task_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM context_digests WHERE id = ? OR id LIKE ? LIMIT 1",
                (clean_id, f"{clean_id}%"),
            ).fetchone()
        if row is None:
            return {"ok": False, "error": f"未找到冷图摘要节点：{clean_id}"}

        try:
            raw_obj = json.loads(row["raw_payload"] or "{}")
        except Exception:
            raw_obj = {}

        return {
            "ok": True,
            "digest_id": str(row["id"]),
            "task_id": str(row["task_id"]),
            "host": str(row["host"]),
            "dimension": str(row["dimension"]),
            "title": str(row["title"]),
            "summary": str(row["summary"]),
            "intents_count": int(row["intents_count"] or 0),
            "facts_count": int(row["facts_count"] or 0),
            "created_at": str(row["created_at"]),
            "raw": raw_obj,
        }
    finally:
        conn.close()


def query_sibling_traces_sync(
    *,
    task_id: str,
    keyword: str = "",
    host: str = "",
    limit: int = 15,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Raw 层按需工具：跨兄弟 Worker 检索同任务持久化执行轨迹（HTTP 请求、命令、意图结论），解决进程内存黑板易失与细节不可查问题。"""
    if not task_id:
        return {"ok": False, "error": "当前未绑定 task_id，无法检索同任务轨迹", "events": [], "intents": []}

    target_db = _resolve_db_path(db_path)
    if not Path(target_db).exists():
        return {"ok": True, "events": [], "intents": [], "total_hits": 0}

    lim = max(1, min(int(limit or 15), 40))
    kw = (keyword or "").strip().lower()
    host_filter = (host or "").strip().lower()

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        events_out: list[dict[str, Any]] = []
        if "task_events" in tables:
            ev_rows = conn.execute(
                """
                SELECT id, agent, kind, message, payload, ts
                FROM task_events
                WHERE task_id = ?
                  AND kind IN (
                      'tool_http', 'tool_shell', 'tool_diff_http_responses', 'tool_session_login',
                      'finding_submitted', 'intent_completed', 'worker_thought', 'planner_round'
                  )
                ORDER BY id DESC
                LIMIT 250
                """,
                (task_id,),
            ).fetchall()
            for r in ev_rows:
                msg = str(r["message"] or "")
                raw_pl = str(r["payload"] or "{}")
                blob = f"{msg} {raw_pl}".lower()
                if kw and kw not in blob:
                    continue
                if host_filter and host_filter not in blob:
                    continue
                try:
                    pl_obj = json.loads(raw_pl) if isinstance(r["payload"], str) else (r["payload"] or {})
                except Exception:
                    pl_obj = {}
                events_out.append({
                    "id": int(r["id"]),
                    "agent": str(r["agent"] or ""),
                    "kind": str(r["kind"] or ""),
                    "message": msg[:260],
                    "url": str(pl_obj.get("url") or "")[:240],
                    "method": str(pl_obj.get("method") or "")[:12],
                    "status_code": pl_obj.get("status_code"),
                    "command": str(pl_obj.get("command") or "")[:200],
                    "ts": str(r["ts"] or ""),
                })
                if len(events_out) >= lim:
                    break

        intents_out: list[dict[str, Any]] = []
        if "exploration_intents" in tables:
            it_rows = conn.execute(
                """
                SELECT id, host, target_url, dimension, title, state, result_summary, facts, reflection, updated_at
                FROM exploration_intents
                WHERE task_id = ?
                ORDER BY updated_at DESC
                LIMIT 80
                """,
                (task_id,),
            ).fetchall()
            for it in it_rows:
                it_host = str(it["host"] or "")
                title = str(it["title"] or "")
                res_sum = str(it["result_summary"] or "")
                ref_txt = _normalize_reflection_text(it["reflection"])
                facts_list = [str(x) for x in _normalize_json_list(it["facts"])]
                blob = f"{it_host} {it['target_url']} {it['dimension']} {title} {res_sum} {ref_txt} {' '.join(facts_list)}".lower()
                if kw and kw not in blob:
                    continue
                if host_filter and host_filter not in it_host.lower() and host_filter not in str(it["target_url"] or "").lower():
                    continue
                intents_out.append({
                    "intent_id": str(it["id"]),
                    "host": it_host,
                    "dimension": str(it["dimension"] or ""),
                    "title": title[:180],
                    "state": str(it["state"] or ""),
                    "result_summary": res_sum[:240],
                    "facts": facts_list[:6],
                    "reflection": ref_txt[:240],
                    "updated_at": str(it["updated_at"] or ""),
                })
                if len(intents_out) >= lim:
                    break

        return {
            "ok": True,
            "task_id": task_id,
            "keyword": keyword,
            "host": host,
            "total_hits": len(events_out) + len(intents_out),
            "events": events_out,
            "intents": intents_out,
        }
    finally:
        conn.close()


def build_tiered_context_bundle(
    *,
    task_name: str,
    candidate_urls: list[str],
    coverage_matrix: dict[str, Any],
    active_intent_count: int,
    completed_intent_count: int,
    findings_count: int,
    planner_todos: list[dict[str, Any]] | None = None,
    hot_facts: list[str] | None = None,
    hot_reflections: list[str] | None = None,
    cross_task_reflections: list[str] | None = None,
    digests: list[dict[str, Any]] | None = None,
    discipline_blocks: list[str] | None = None,
    critical_errata: list[str] | None = None,
    index_max_bytes: int = INDEX_MAX_BYTES,
    summary_max_bytes: int = SUMMARY_MAX_BYTES,
) -> dict[str, Any]:
    """按 Index <= 3KB / Summary <= 12KB / Critical Errata & Discipline 永不折叠契约组装上下文快照。"""
    _ERRATA_MARKERS = (
        "[更正]", "[撤回]", "[修订]", "[冲突]", "errata", "retracted",
        "falsified", "revised", "missing_dependency", "stale_dependency", "已驳回", "已失效",
    )
    untested_dims = [
        d["dimension"]
        for d in (coverage_matrix.get("dimensions") or [])
        if d.get("state") == "untested"
    ]
    uncovered_cells = (coverage_matrix.get("asset_matrix") or {}).get("uncovered_cells") or []
    cov_ratio = float(coverage_matrix.get("coverage_ratio") or 0.0)
    cell_ratio = float((coverage_matrix.get("asset_matrix") or {}).get("cell_coverage_ratio") or 0.0)

    digest_list = list(digests or [])
    digest_ptrs = [
        f"[digest:{d['id']}] {d.get('host', '')}/{d.get('dimension', '')}({d.get('intents_count', 0)}意图)"
        for d in digest_list[:12]
    ]

    # Hoist critical errata / retractions / dependency conflicts from ANY position in hot_facts (never truncated)
    all_facts = [str(fc or "") for fc in (hot_facts or []) if str(fc or "").strip()]
    errata_items: list[str] = []
    for em in (critical_errata or []):
        s = str(em or "").strip()
        if s and s not in errata_items:
            errata_items.append(s)
    regular_facts: list[str] = []
    for fc in all_facts:
        low_fc = fc.lower()
        if any(m in low_fc for m in _ERRATA_MARKERS):
            if fc not in errata_items:
                errata_items.append(fc)
        else:
            regular_facts.append(fc)

    # 1. Index 层（<= 3 KB）
    index_lines = [
        "# [Index 层 · 全局态势索引]",
        f"- 任务名称：{task_name}",
        f"- 候选入口（{len(candidate_urls)}）：{', '.join(candidate_urls[:12]) or '无'}",
        f"- 维度覆盖率：{int(cov_ratio * 100)}% | 资产×维度单元覆盖率：{int(cell_ratio * 100)}%",
        f"- 未触达评估维度：{', '.join(untested_dims) if untested_dims else '核心维度均已触达'}",
        "- 优先补盲单元格（Asset×Dimension）："
        + (
            ", ".join(f"{c['host']}[{c['dimension']}]" for c in uncovered_cells[:14])
            if uncovered_cells
            else "无明显空白单元格"
        ),
        f"- 意图队列：活跃/待派发={active_intent_count}，终态已完成={completed_intent_count}，已证实漏洞={findings_count}",
    ]
    if digest_ptrs:
        index_lines.append("- 冷图归档索引（按需调 expand_graph_digest 展开）：" + "；".join(digest_ptrs))

    raw_index_text = "\n".join(index_lines)
    index_text, index_truncated = truncate_utf8_bytes(raw_index_text, index_max_bytes)
    index_bytes = utf8_byte_len(index_text)

    # 2. Summary 层（<= 12 KB）— explicitly count dropped/shortened items
    kept_facts = regular_facts[:18]
    dropped_facts_count = max(0, len(regular_facts) - len(kept_facts))
    shortened_facts_count = sum(1 for fc in kept_facts if len(fc) > 260)
    all_refs = [str(rf or "") for rf in (hot_reflections or []) if str(rf or "").strip()]
    kept_refs = all_refs[:14]
    dropped_reflections_count = max(0, len(all_refs) - len(kept_refs))

    summary_sections: list[str] = ["# [Summary 层 · 热点事实、双向反思与冷图摘要]"]
    if planner_todos:
        summary_sections.append(
            "## 跨轮待办（planner_todo）\n"
            + "\n".join(
                f"- [{t.get('status', 'pending')}] ({t.get('id', '')}) {t.get('title', '')}"
                for t in planner_todos[:15]
                if isinstance(t, dict)
            )
        )
    if kept_facts:
        note = ""
        if dropped_facts_count or shortened_facts_count:
            note = f"（已省略 {dropped_facts_count} 条，缩短 {shortened_facts_count} 条）"
        summary_sections.append(
            f"## 近期已证实事实（Hot Facts）{note}\n" + "\n".join(f"- {fc[:260]}" for fc in kept_facts)
        )
    if kept_refs:
        rnote = f"（已省略 {dropped_reflections_count} 条）" if dropped_reflections_count else ""
        summary_sections.append(
            f"## 本任务前序踩坑反思（勿重复无效死胡同）{rnote}\n"
            + "\n".join(f"- {rf[:280]}" for rf in kept_refs)
        )
    if cross_task_reflections:
        summary_sections.append(
            "## 跨任务同域历史负向经验（Persistent Negative Memory）\n"
            + "\n".join(f"- {crf[:260]}" for crf in cross_task_reflections[:8])
        )
    if digest_list:
        summary_sections.append(
            "## 历史子图冷压摘要（Cold Digests）\n"
            + "\n".join(f"- {d.get('summary', '')[:420]}" for d in digest_list[:10])
        )

    raw_summary_text = "\n\n".join(summary_sections)
    summary_text, summary_truncated = truncate_utf8_bytes(raw_summary_text, summary_max_bytes)
    summary_bytes = utf8_byte_len(summary_text)

    # 3. Critical Errata 层（严禁截断，完整保留）
    errata_text = ""
    if errata_items:
        errata_text = "\n".join(f"- {item}" for item in errata_items)

    # 4. Discipline 层（严禁截断，100% 原样保留）
    clean_disc = [b.strip() for b in (discipline_blocks or []) if str(b or "").strip()]
    discipline_text = "\n\n".join(clean_disc)
    discipline_bytes = utf8_byte_len(discipline_text)

    # 5. Raw 层按需引导说明
    raw_hint = (
        "# [Raw 层 · 零常驻按需读取说明]\n"
        "原始报文、兄弟 Worker 历史请求与冷图归档详情不在每轮重复塞入上下文；"
        "需要核查细节时，请按需调用 `expand_graph_digest(digest_id)` 或 `query_sibling_traces(keyword, host)`。"
    )

    parts = [index_text]
    if errata_text:
        parts.append("# [Critical Errata · 高优更正与冲突提示]\n" + errata_text)
    parts.append(summary_text)
    if discipline_text:
        parts.append("# [Discipline 层 · 不可折叠硬约束]\n" + discipline_text)
    parts.append(raw_hint)
    full_prompt = "\n\n".join(parts)

    return {
        "prompt": full_prompt,
        "total_bytes": utf8_byte_len(full_prompt),
        "dropped_facts_count": dropped_facts_count,
        "shortened_facts_count": shortened_facts_count,
        "dropped_reflections_count": dropped_reflections_count,
        "critical_errata_count": len(errata_items),
        "layers": {
            "index": {
                "bytes": index_bytes,
                "max_bytes": index_max_bytes,
                "utilization": round(index_bytes / max(1, index_max_bytes), 4),
                "truncated": index_truncated,
                "text": index_text,
            },
            "critical_errata": {
                "bytes": utf8_byte_len(errata_text),
                "never_folded": True,
                "count": len(errata_items),
                "text": errata_text,
            },
            "summary": {
                "bytes": summary_bytes,
                "max_bytes": summary_max_bytes,
                "utilization": round(summary_bytes / max(1, summary_max_bytes), 4),
                "truncated": summary_truncated,
                "dropped_facts_count": dropped_facts_count,
                "shortened_facts_count": shortened_facts_count,
                "dropped_reflections_count": dropped_reflections_count,
                "text": summary_text,
            },
            "discipline": {
                "bytes": discipline_bytes,
                "never_folded": True,
                "blocks_count": len(clean_disc),
                "text": discipline_text,
            },
            "raw": {
                "mode": "on_demand",
                "digests_available": len(digest_list),
                "tools": ["expand_graph_digest", "query_sibling_traces"],
            },
        },
    }
