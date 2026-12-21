"""双图实时写回工具底座（upsert_assets + record_fact）。

打通 Worker 执行期到全局六类资产真值库（GlobalAsset）与任务级双图（FusionGraphNode / FusionGraphEdge）
的实时写回闭环：
1. Worker 发现新子域、隐藏接口、Swagger/SourceMap 路由或小程序后端地址时，通过 upsert_assets 实时入图；
2. Worker 实证确认关键业务事实（鉴权规则、租户隔离字段、网关路由、中间件特征）时，通过 record_fact
   实时写入探索图 fact 节点并建立 covers / yields 血缘边，反哺 Planner 按覆盖缺口精准派单。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import ipaddress
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from app.db.session import DB_PATH
from app.fusion import scope_guard

VALID_FACT_CATEGORIES = (
    "auth_rule",
    "endpoint_contract",
    "tech_stack",
    "tenant_boundary",
    "sensitive_exposure",
    "waf_boundary",
    "business_flow",
    "general",
)


def _node_id(*parts: Any) -> str:
    raw = "|".join(str(p or "") for p in parts)
    return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()[:24]


def _is_ip(val: str) -> bool:
    try:
        ipaddress.ip_address((val or "").strip())
        return True
    except ValueError:
        return False


def _calc_c_seg(ip_val: str) -> str:
    try:
        addr = ipaddress.ip_address((ip_val or "").strip())
        if addr.version == 4:
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    except ValueError:
        pass
    return ""


def _merge_json_list(raw_json: str | None, extra: list[Any]) -> str:
    try:
        cur = json.loads(raw_json) if raw_json else []
        if not isinstance(cur, list):
            cur = []
    except Exception:
        cur = []
    for item in extra or []:
        if item is not None and item != "" and item not in cur:
            cur.append(item)
    return json.dumps(cur[:100], ensure_ascii=False)


def _upsert_asset_row_sqlite(
    conn: sqlite3.Connection,
    *,
    asset_type: str,
    dedup_key: str,
    value: str,
    root_domain: str = "",
    host: str = "",
    ip: str = "",
    port: int = 0,
    protocol: str = "",
    status_code: int = 0,
    title: str = "",
    method: str = "",
    params: list[str] | None = None,
    technologies: list[str] | None = None,
    source: str = "worker_upsert",
    task_id: str = "",
    metadata: dict[str, Any] | None = None,
) -> bool:
    """在 SQLite 连接中幂等插入或合并一条 global_assets 记录。返回 is_new。"""
    now_str = datetime.now(timezone.utc).isoformat()
    row = conn.execute(
        "SELECT id, technologies, params, task_ids, metadata_json, status_code, title FROM global_assets WHERE asset_type = ? AND dedup_key = ?",
        (asset_type, dedup_key[:512]),
    ).fetchone()

    task_list = [task_id] if task_id else []
    if row is None:
        conn.execute(
            """
            INSERT INTO global_assets (
                id, asset_type, dedup_key, value, company_id, company_name, company_source,
                root_domain, host, ip, c_segment, port, protocol, status_code, title,
                technologies, open_ports, bound_domains, method, params, source,
                task_ids, metadata_json, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, NULL, '', 'scope', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uuid.uuid4().hex,
                asset_type,
                dedup_key[:512],
                (value or dedup_key)[:1000],
                root_domain[:255],
                host[:255],
                ip[:64],
                _calc_c_seg(ip)[:64] if ip else "",
                int(port or 0),
                protocol[:32],
                int(status_code or 0),
                (title or "")[:500],
                _merge_json_list(None, technologies or []),
                _merge_json_list(None, [int(port)] if port else []),
                _merge_json_list(None, [host] if (host and not _is_ip(host)) else []),
                (method or "")[:16],
                _merge_json_list(None, params or []),
                source[:32],
                _merge_json_list(None, task_list),
                json.dumps(metadata or {}, ensure_ascii=False),
                now_str,
                now_str,
            ),
        )
        return True

    merged_tech = _merge_json_list(row["technologies"], technologies or [])
    merged_params = _merge_json_list(row["params"], params or [])
    merged_tasks = _merge_json_list(row["task_ids"], task_list)
    try:
        old_meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        if not isinstance(old_meta, dict):
            old_meta = {}
    except Exception:
        old_meta = {}
    if metadata:
        old_meta.update(metadata)
    new_sc = int(status_code) if status_code else int(row["status_code"] or 0)
    new_title = (title or "")[:500] if title else (row["title"] or "")

    conn.execute(
        """
        UPDATE global_assets
           SET technologies = ?,
               params = ?,
               task_ids = ?,
               metadata_json = ?,
               status_code = ?,
               title = ?,
               last_seen = ?
         WHERE id = ?
        """,
        (
            merged_tech,
            merged_params,
            merged_tasks,
            json.dumps(old_meta, ensure_ascii=False),
            new_sc,
            new_title,
            now_str,
            row["id"],
        ),
    )
    return False


def _upsert_fusion_node_sqlite(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    node_id: str,
    graph: str,
    kind: str,
    label: str,
    ref_id: str = "",
    payload: dict[str, Any] | None = None,
) -> str:
    if not task_id:
        return node_id
    pk_id = _node_id(task_id, node_id)
    now_str = datetime.now(timezone.utc).isoformat()
    try:
        exists = conn.execute(
            "SELECT id FROM fusion_graph_nodes WHERE id = ?",
            (pk_id,),
        ).fetchone()
    except sqlite3.OperationalError:
        return pk_id
    if exists is None:
        conn.execute(
            """
            INSERT INTO fusion_graph_nodes (id, task_id, graph, kind, label, ref_id, payload, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pk_id,
                task_id,
                graph[:20],
                kind[:30],
                label[:500],
                ref_id[:64],
                json.dumps(payload or {}, ensure_ascii=False),
                now_str,
            ),
        )
    return pk_id


def _upsert_fusion_edge_sqlite(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    kind: str,
    src: str,
    dst: str,
) -> None:
    if not task_id or not src or not dst:
        return
    now_str = datetime.now(timezone.utc).isoformat()
    try:
        exists = conn.execute(
            "SELECT id FROM fusion_graph_edges WHERE task_id = ? AND kind = ? AND src = ? AND dst = ?",
            (task_id, kind, src, dst),
        ).fetchone()
    except sqlite3.OperationalError:
        return
    if exists is None:
        conn.execute(
            """
            INSERT INTO fusion_graph_edges (id, task_id, kind, src, dst, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (uuid.uuid4().hex, task_id, kind[:30], src[:32], dst[:32], now_str),
        )


def upsert_assets_sync(
    assets: list[dict[str, Any]],
    *,
    task_id: str = "",
    source: str = "worker_upsert",
    allowed_roots: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """批量将发现的域名、服务、API 端点实时写入全局资产图与任务双图。"""
    if not isinstance(assets, list) or not assets:
        return {"ok": False, "error": "assets 列表不能为空"}

    target_db = str(db_path or DB_PATH)
    scope = scope_guard.normalize_scope({"roots": allowed_roots or []}) if allowed_roots else None

    inserted_counts = {"root_domain": 0, "subdomain": 0, "ip": 0, "service": 0, "endpoint": 0}
    skipped_foreign = 0
    processed = 0

    try:
        conn = _gateway_connect(target_db, timeout=8.0)
        conn.row_factory = sqlite3.Row
        try:
            for item in assets[:120]:
                if not isinstance(item, dict):
                    continue
                raw_url = str(item.get("url") or "").strip()
                raw_host = str(item.get("host") or "").strip()
                raw_ip = str(item.get("ip") or "").strip()
                method = str(item.get("method") or "GET").strip().upper()[:12]
                title = str(item.get("title") or "").strip()
                sc = int(item.get("status_code") or 0)
                params = [str(p).strip() for p in (item.get("params") or []) if str(p).strip()]
                techs = [str(t).strip() for t in (item.get("technologies") or []) if str(t).strip()]
                auth_req = item.get("auth_required")

                parsed = None
                if raw_url:
                    u_norm = raw_url if "://" in raw_url else f"https://{raw_url}"
                    try:
                        parsed = urlsplit(u_norm)
                    except ValueError:
                        parsed = None

                host = scope_guard.normalize_host(raw_host or raw_url)
                if not host and not _is_ip(raw_ip):
                    continue

                if scope and scope.get("roots"):
                    wb = scope_guard.check_writeback(raw_url or host or raw_ip, scope)
                    if wb["classification"] == "foreign":
                        skipped_foreign += 1
                        continue

                processed += 1
                root_dom = ""
                if host and not _is_ip(host):
                    root_dom = scope_guard.root_domain(host)
                    if root_dom:
                        if _upsert_asset_row_sqlite(
                            conn, asset_type="root_domain", dedup_key=root_dom, value=root_dom,
                            root_domain=root_dom, host=root_dom, source=source, task_id=task_id,
                        ):
                            inserted_counts["root_domain"] += 1
                    if _upsert_asset_row_sqlite(
                        conn, asset_type="subdomain", dedup_key=host, value=host,
                        root_domain=root_dom, host=host, ip=raw_ip if _is_ip(raw_ip) else "",
                        title=title, technologies=techs, source=source, task_id=task_id,
                    ):
                        inserted_counts["subdomain"] += 1

                    if task_id:
                        sub_nid = _upsert_fusion_node_sqlite(conn, task_id=task_id, node_id=_node_id("asset", "subdomain", host), graph="asset", kind="subdomain", label=host, ref_id=host)
                        if root_dom:
                            root_nid = _upsert_fusion_node_sqlite(conn, task_id=task_id, node_id=_node_id("asset", "root_domain", root_dom), graph="asset", kind="root_domain", label=root_dom, ref_id=root_dom)
                            _upsert_fusion_edge_sqlite(conn, task_id=task_id, kind="anchors", src=sub_nid, dst=root_nid)

                if raw_ip and _is_ip(raw_ip):
                    if _upsert_asset_row_sqlite(
                        conn, asset_type="ip", dedup_key=raw_ip, value=raw_ip,
                        root_domain=root_dom, host=host or raw_ip, ip=raw_ip, source=source, task_id=task_id,
                    ):
                        inserted_counts["ip"] += 1

                if parsed and (host or _is_ip(raw_ip)):
                    scheme = (parsed.scheme or "https").lower()
                    port = parsed.port or (443 if scheme == "https" else 80)
                    srv_host = host or raw_ip
                    default_p = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
                    srv_url = f"{scheme}://{srv_host}" if default_p else f"{scheme}://{srv_host}:{port}"
                    if _upsert_asset_row_sqlite(
                        conn, asset_type="service", dedup_key=srv_url.lower(), value=srv_url,
                        root_domain=root_dom, host=srv_host, ip=raw_ip if _is_ip(raw_ip) else "",
                        port=port, protocol=scheme, status_code=sc, title=title,
                        technologies=techs, source=source, task_id=task_id,
                    ):
                        inserted_counts["service"] += 1

                    if parsed.path and parsed.path != "/":
                        ep_url = f"{srv_url}{parsed.path}"
                        q_params = list(parse_qs(parsed.query).keys()) if parsed.query else []
                        all_params = list(dict.fromkeys([*params, *q_params]))
                        meta: dict[str, Any] = {}
                        if auth_req is not None:
                            meta["auth_required"] = bool(auth_req)
                        if item.get("summary"):
                            meta["summary"] = str(item["summary"])[:200]
                        if _upsert_asset_row_sqlite(
                            conn, asset_type="endpoint", dedup_key=f"{method}:{ep_url.lower()}", value=ep_url,
                            root_domain=root_dom, host=srv_host, port=port, protocol=scheme,
                            status_code=sc, method=method, params=all_params,
                            source=source, task_id=task_id, metadata=meta,
                        ):
                            inserted_counts["endpoint"] += 1

                        if task_id:
                            ep_nid = _upsert_fusion_node_sqlite(
                                conn, task_id=task_id, node_id=_node_id("asset", "endpoint", f"{srv_host}{parsed.path}"), graph="asset", kind="endpoint",
                                label=f"{method} {srv_host}{parsed.path}", ref_id=srv_host, payload=meta,
                            )
                            sub_nid = _upsert_fusion_node_sqlite(conn, task_id=task_id, node_id=_node_id("asset", "subdomain", srv_host), graph="asset", kind="subdomain", label=srv_host, ref_id=srv_host)
                            _upsert_fusion_edge_sqlite(conn, task_id=task_id, kind="anchors", src=ep_nid, dst=sub_nid)

            conn.commit()
        finally:
            conn.close()
    except Exception as exc:
        return {"ok": False, "error": f"资产实时写回失败: {exc}", "total_new": 0}

    return {
        "ok": True,
        "processed": processed,
        "inserted": inserted_counts,
        "skipped_foreign": skipped_foreign,
        "total_new": sum(inserted_counts.values()),
    }


def record_fact_sync(
    fact: str,
    *,
    category: str = "general",
    target_url: str = "",
    dimension: str = "",
    evidence: str = "",
    task_id: str = "",
    intent_id: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """将已实证的业务/架构/鉴权事实实时写入任务双图（探索图 fact 节点 + 关联意图 facts）。"""
    text = (fact or "").strip()
    if not text:
        return {"ok": False, "error": "fact 内容不能为空"}
    cat = (category or "general").strip().lower()
    if cat not in VALID_FACT_CATEGORIES:
        cat = "general"

    host = scope_guard.normalize_host(target_url) if target_url else ""
    fact_nid = _node_id("exploration", "fact", task_id, cat, host, text[:120])
    payload = {
        "category": cat,
        "target_url": target_url[:500],
        "host": host,
        "dimension": dimension[:40],
        "evidence": (evidence or "")[:600],
        "intent_id": intent_id,
    }

    target_db = str(db_path or DB_PATH)
    persisted = False
    if task_id:
        try:
            conn = _gateway_connect(target_db, timeout=8.0)
            conn.row_factory = sqlite3.Row
            try:
                fact_pk = _upsert_fusion_node_sqlite(
                    conn,
                    task_id=task_id,
                    node_id=fact_nid,
                    graph="exploration",
                    kind="fact",
                    label=f"[{cat}] {text[:180]}",
                    ref_id=intent_id or host,
                    payload=payload,
                )
                if host:
                    sub_pk = _upsert_fusion_node_sqlite(
                        conn, task_id=task_id, node_id=_node_id("asset", "subdomain", host), graph="asset", kind="subdomain", label=host, ref_id=host
                    )
                    _upsert_fusion_edge_sqlite(conn, task_id=task_id, kind="covers", src=fact_pk, dst=sub_pk)
                if intent_id:
                    int_pk = _upsert_fusion_node_sqlite(
                        conn, task_id=task_id, node_id=_node_id("exploration", "intent", intent_id), graph="exploration", kind="intent", label=f"Intent {intent_id[:8]}", ref_id=intent_id
                    )
                    _upsert_fusion_edge_sqlite(conn, task_id=task_id, kind="yields", src=int_pk, dst=fact_pk)
                    row = conn.execute(
                        "SELECT facts FROM exploration_intents WHERE id = ? AND task_id = ?",
                        (intent_id, task_id),
                    ).fetchone()
                    if row is not None:
                        merged = _merge_json_list(row["facts"], [f"[{cat}] {text[:220]}"])
                        conn.execute(
                            "UPDATE exploration_intents SET facts = ? WHERE id = ?",
                            (merged, intent_id),
                        )
                conn.commit()
                persisted = True
            finally:
                conn.close()
        except Exception:
            persisted = False

    return {
        "ok": True,
        "fact_node_id": fact_nid,
        "category": cat,
        "host": host,
        "persisted_to_graph": persisted,
        "guidance": "事实已固化至双图探索节点与认知卡，Planner 与同任务其它智能体可实时读取复用。",
    }
