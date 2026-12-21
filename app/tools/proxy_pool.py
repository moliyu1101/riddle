"""多出口代理池（HTTP / HTTPS / SOCKS5 批量与订阅导入、健康轮换、连续失败熔断与任务级出口回执）。

核心设计：
1. 支持单条添加、多行批量导入（http://, socks5://, host:port, host:port:user:pass）及 Base64 订阅文本解析；
2. 账密脱敏：代理 URL 若含认证口令（user:pass@host:port），公开 API 与出口回执一律脱敏展示；
3. 自动轮换与熔断：支持 round_robin / least_fail 调度；同一节点连续 3 次传输层失败自动熔断冷却 300 秒；
4. 任务级只读出口回执（Task Egress Receipt）：按 (task_id, proxy_key) 聚合记录每次任务的真实出网通道、请求计数与首末时间，满足企业授权审计溯源。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import base64
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.db.session import DB_PATH

PROXY_FAIL_THRESHOLD = 3
PROXY_COOLDOWN_SECONDS = 300
VALID_PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")

_RR_LOCK = threading.Lock()
_RR_COUNTER = 0


def _ensure_proxy_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS proxy_nodes (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL DEFAULT '',
            proxy_url TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1,
            fail_streak INTEGER NOT NULL DEFAULT 0,
            cooldown_until TEXT,
            total_requests INTEGER NOT NULL DEFAULT 0,
            total_failures INTEGER NOT NULL DEFAULT 0,
            last_latency_ms INTEGER NOT NULL DEFAULT 0,
            last_exit_ip TEXT NOT NULL DEFAULT '',
            last_error TEXT NOT NULL DEFAULT '',
            last_checked_at TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS proxy_pool_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            global_enabled INTEGER NOT NULL DEFAULT 0,
            strategy TEXT NOT NULL DEFAULT 'round_robin',
            fallback_direct INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS task_egress_receipts (
            id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            egress_mode TEXT NOT NULL DEFAULT 'direct',
            proxy_id TEXT NOT NULL DEFAULT '',
            masked_endpoint TEXT NOT NULL DEFAULT 'direct',
            exit_ip TEXT NOT NULL DEFAULT '',
            request_count INTEGER NOT NULL DEFAULT 0,
            first_used_at TEXT NOT NULL,
            last_used_at TEXT NOT NULL,
            UNIQUE(task_id, masked_endpoint)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_egress_task ON task_egress_receipts(task_id)")


def mask_proxy_url(proxy_url: str) -> str:
    """隐藏代理 URL 中的认证密码，仅保留协议、用户名首字符与主机端口。"""
    raw = (proxy_url or "").strip()
    if not raw or raw == "direct":
        return "direct"
    try:
        sp = urlsplit(raw)
        if not sp.password:
            return raw
        user_mask = f"{sp.username[:2]}***" if sp.username else "***"
        host_part = f"{sp.hostname}:{sp.port}" if sp.port else (sp.hostname or "")
        netloc = f"{user_mask}:******@{host_part}"
        return urlunsplit((sp.scheme, netloc, sp.path, "", ""))
    except Exception:
        return "proxy://***"


def normalize_proxy_line(line: str, default_scheme: str = "http") -> str:
    """将常见代理行格式标准化为合法 URI；无效返回空串。"""
    s = (line or "").split("#", 1)[0].strip()
    if not s:
        return ""
    if "://" in s:
        sp = urlsplit(s)
        scheme = sp.scheme.lower()
        if scheme not in VALID_PROXY_SCHEMES or not sp.hostname or not sp.port:
            return ""
        return s

    parts = s.split(":")
    sch = default_scheme if default_scheme in VALID_PROXY_SCHEMES else "http"
    if len(parts) == 2 and parts[1].isdigit():
        return f"{sch}://{parts[0]}:{parts[1]}"
    if len(parts) == 4 and parts[1].isdigit():
        host, port, user, pwd = parts
        return f"{sch}://{user}:{pwd}@{host}:{port}"
    return ""


def _parse_clash_yaml_proxies(blob: str) -> list[tuple[str, str]]:
    """零强依赖解析 Clash / Mihomo YAML 订阅中的 HTTP / HTTPS / SOCKS5 节点条目。"""
    if "proxies:" not in blob:
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    # 1) 优先尝试标准 PyYAML（若环境已装）
    try:
        import yaml  # type: ignore

        doc = yaml.safe_load(blob)
        if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
            for p in doc["proxies"]:
                if not isinstance(p, dict):
                    continue
                ptype = str(p.get("type") or "").strip().lower()
                server = str(p.get("server") or "").strip()
                port = p.get("port")
                if not server or not port:
                    continue
                if ptype in ("socks5", "socks"):
                    scheme = "socks5"
                elif ptype == "http":
                    scheme = "https" if p.get("tls") else "http"
                else:
                    continue
                user = str(p.get("username") or "").strip()
                pwd = str(p.get("password") or "").strip()
                auth = f"{user}:{pwd}@" if user else ""
                uri = f"{scheme}://{auth}{server}:{int(port)}"
                lbl = str(p.get("name") or f"{server}:{port}").strip()[:80]
                if uri not in seen:
                    seen.add(uri)
                    out.append((uri, lbl))
            if out:
                return out[:200]
    except Exception:
        pass

    # 2) 纯正则行内字典兜底（如 `- {name: HK-01, type: socks5, server: 1.2.3.4, port: 1080}`）
    import re

    for m in re.finditer(r"\{([^{}\n]+)\}", blob):
        kv: dict[str, str] = {}
        for pair in m.group(1).split(","):
            if ":" not in pair:
                continue
            k, v = pair.split(":", 1)
            kv[k.strip().lower()] = v.strip().strip("'\"")
        ptype = kv.get("type", "").lower()
        server = kv.get("server", "")
        port = kv.get("port", "")
        if ptype in ("http", "socks5", "socks") and server and port.isdigit():
            sch = "socks5" if ptype.startswith("socks") else ("https" if kv.get("tls") == "true" else "http")
            user, pwd = kv.get("username", ""), kv.get("password", "")
            auth = f"{user}:{pwd}@" if user else ""
            uri = f"{sch}://{auth}{server}:{port}"
            if uri not in seen:
                seen.add(uri)
                out.append((uri, kv.get("name", f"{server}:{port}")[:80]))
    return out[:200]


def parse_subscription_or_lines(raw_text: str, default_scheme: str = "http") -> list[tuple[str, str]]:
    """支持 Clash YAML 订阅、Base64 订阅体或明文多行解析，返回 `[(proxy_url, label), ...]`。"""
    blob = (raw_text or "").strip()
    if not blob:
        return []

    clash_nodes = _parse_clash_yaml_proxies(blob)
    if clash_nodes:
        return clash_nodes

    # 若无换行且无冒号，尝试 Base64 订阅解码
    if "\n" not in blob and "://" not in blob and ":" not in blob:
        try:
            pad = (-len(blob)) % 4
            decoded = base64.b64decode(blob + ("=" * pad)).decode("utf-8", errors="ignore")
            if decoded.strip():
                blob = decoded
                clash_after = _parse_clash_yaml_proxies(blob)
                if clash_after:
                    return clash_after
        except Exception:
            pass

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_line in blob.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        label = ""
        if "#" in raw_line:
            _, label = raw_line.split("#", 1)
            label = label.strip()[:80]
        norm = normalize_proxy_line(raw_line, default_scheme=default_scheme)
        if norm and norm not in seen:
            seen.add(norm)
            out.append((norm, label))
    return out[:200]


def get_pool_settings(*, db_path: str | Path | None = None) -> dict[str, Any]:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        row = conn.execute("SELECT * FROM proxy_pool_settings WHERE id = 1").fetchone()
        if row is None:
            return {"global_enabled": False, "strategy": "round_robin", "fallback_direct": True}
        return {
            "global_enabled": bool(row["global_enabled"]),
            "strategy": row["strategy"] or "round_robin",
            "fallback_direct": bool(row["fallback_direct"]),
        }
    finally:
        conn.close()


def update_pool_settings(
    *,
    global_enabled: bool | None = None,
    strategy: str | None = None,
    fallback_direct: bool | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    cur = get_pool_settings(db_path=db_path)
    g_en = cur["global_enabled"] if global_enabled is None else bool(global_enabled)
    strat = cur["strategy"] if strategy is None else (strategy if strategy in ("round_robin", "least_fail") else "round_robin")
    fb = cur["fallback_direct"] if fallback_direct is None else bool(fallback_direct)
    now_str = datetime.now(timezone.utc).isoformat()

    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    try:
        _ensure_proxy_tables(conn)
        conn.execute(
            """
            INSERT INTO proxy_pool_settings (id, global_enabled, strategy, fallback_direct, updated_at)
            VALUES (1, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                global_enabled = excluded.global_enabled,
                strategy = excluded.strategy,
                fallback_direct = excluded.fallback_direct,
                updated_at = excluded.updated_at
            """,
            (int(g_en), strat, int(fb), now_str),
        )
        conn.commit()
    finally:
        conn.close()
    return {"global_enabled": g_en, "strategy": strat, "fallback_direct": fb}


def import_proxies(
    raw_text: str,
    *,
    default_scheme: str = "http",
    label_prefix: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    parsed = parse_subscription_or_lines(raw_text, default_scheme=default_scheme)
    if not parsed:
        return {"ok": False, "added": 0, "skipped": 0, "error": "未解析到合法代理节点（支持 http/https/socks5 URI 或 host:port）"}

    now_str = datetime.now(timezone.utc).isoformat()
    added = 0
    skipped = 0
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    try:
        _ensure_proxy_tables(conn)
        for idx, (p_url, lbl) in enumerate(parsed):
            eff_lbl = lbl or (f"{label_prefix}-{idx + 1}" if label_prefix else mask_proxy_url(p_url))
            cur = conn.execute("SELECT id FROM proxy_nodes WHERE proxy_url = ?", (p_url,)).fetchone()
            if cur is not None:
                skipped += 1
                continue
            conn.execute(
                "INSERT INTO proxy_nodes (id, label, proxy_url, enabled, created_at) VALUES (?, ?, ?, 1, ?)",
                (f"px_{uuid.uuid4().hex[:10]}", eff_lbl[:80], p_url, now_str),
            )
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "added": added, "skipped": skipped, "parsed_total": len(parsed)}


def _is_in_cooldown(cooldown_until: str | None, now: datetime | None = None) -> bool:
    if not cooldown_until:
        return False
    try:
        dt = datetime.fromisoformat(cooldown_until.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt > (now or datetime.now(timezone.utc))
    except Exception:
        return False


def list_proxies(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        rows = conn.execute("SELECT * FROM proxy_nodes ORDER BY created_at DESC").fetchall()
    finally:
        conn.close()

    now = datetime.now(timezone.utc)
    out: list[dict[str, Any]] = []
    for r in rows:
        cooling = _is_in_cooldown(r["cooldown_until"], now=now)
        out.append({
            "id": r["id"],
            "label": r["label"],
            "masked_url": mask_proxy_url(r["proxy_url"]),
            "enabled": bool(r["enabled"]),
            "circuit_open": cooling,
            "fail_streak": int(r["fail_streak"] or 0),
            "cooldown_until": r["cooldown_until"] or "",
            "total_requests": int(r["total_requests"] or 0),
            "total_failures": int(r["total_failures"] or 0),
            "last_latency_ms": int(r["last_latency_ms"] or 0),
            "last_exit_ip": r["last_exit_ip"] or "",
            "last_error": r["last_error"] or "",
            "last_checked_at": r["last_checked_at"] or "",
            "created_at": r["created_at"],
        })
    return out


def delete_or_toggle_proxy(
    proxy_id: str,
    *,
    action: str = "delete",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        row = conn.execute("SELECT * FROM proxy_nodes WHERE id = ?", (proxy_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": "代理节点不存在"}
        if action == "delete":
            conn.execute("DELETE FROM proxy_nodes WHERE id = ?", (proxy_id,))
        elif action == "enable":
            conn.execute("UPDATE proxy_nodes SET enabled = 1, fail_streak = 0, cooldown_until = NULL WHERE id = ?", (proxy_id,))
        elif action == "disable":
            conn.execute("UPDATE proxy_nodes SET enabled = 0 WHERE id = ?", (proxy_id,))
        elif action == "reset_breaker":
            conn.execute("UPDATE proxy_nodes SET fail_streak = 0, cooldown_until = NULL, last_error = '' WHERE id = ?", (proxy_id,))
        else:
            return {"ok": False, "error": f"不支持的动作: {action}"}
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "id": proxy_id, "action": action}


def select_proxy_for_request(
    *,
    force_use_pool: bool | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """按轮换策略挑选一个健康可用的代理节点；未启用或无可用节点时返回 None。"""
    global _RR_COUNTER
    settings = get_pool_settings(db_path=db_path)
    if force_use_pool is False:
        return None
    if force_use_pool is None and not settings["global_enabled"]:
        return None

    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        rows = conn.execute("SELECT * FROM proxy_nodes WHERE enabled = 1 ORDER BY id").fetchall()
    finally:
        conn.close()

    now = datetime.now(timezone.utc)
    healthy = [dict(r) for r in rows if not _is_in_cooldown(r["cooldown_until"], now=now)]
    if not healthy:
        return None

    if settings["strategy"] == "least_fail":
        healthy.sort(key=lambda x: (int(x["fail_streak"] or 0), int(x["last_latency_ms"] or 9999)))
        chosen = healthy[0]
    else:
        with _RR_LOCK:
            idx = _RR_COUNTER % len(healthy)
            _RR_COUNTER += 1
        chosen = healthy[idx]

    return {
        "id": chosen["id"],
        "label": chosen["label"],
        "proxy_url": chosen["proxy_url"],
        "masked_url": mask_proxy_url(chosen["proxy_url"]),
        "exit_ip": chosen["last_exit_ip"] or "",
        "fallback_direct": settings["fallback_direct"],
    }


def report_proxy_outcome(
    proxy_id: str,
    *,
    ok: bool,
    latency_ms: int = 0,
    exit_ip: str = "",
    error: str = "",
    db_path: str | Path | None = None,
) -> None:
    """上报代理请求结果；连续失败 ≥3 次自动触发 5 分钟熔断冷却。"""
    if not proxy_id:
        return
    now = datetime.now(timezone.utc)
    now_str = now.isoformat()
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        row = conn.execute("SELECT fail_streak, total_requests, total_failures, last_exit_ip FROM proxy_nodes WHERE id = ?", (proxy_id,)).fetchone()
        if row is None:
            return
        tot_req = int(row["total_requests"] or 0) + 1
        if ok:
            conn.execute(
                """
                UPDATE proxy_nodes
                   SET fail_streak = 0,
                       cooldown_until = NULL,
                       total_requests = ?,
                       last_latency_ms = ?,
                       last_exit_ip = ?,
                       last_error = '',
                       last_checked_at = ?
                 WHERE id = ?
                """,
                (tot_req, max(0, int(latency_ms)), (exit_ip or row["last_exit_ip"] or "")[:64], now_str, proxy_id),
            )
        else:
            streak = int(row["fail_streak"] or 0) + 1
            tot_fail = int(row["total_failures"] or 0) + 1
            cd_str = (now + timedelta(seconds=PROXY_COOLDOWN_SECONDS)).isoformat() if streak >= PROXY_FAIL_THRESHOLD else None
            conn.execute(
                """
                UPDATE proxy_nodes
                   SET fail_streak = ?,
                       cooldown_until = COALESCE(?, cooldown_until),
                       total_requests = ?,
                       total_failures = ?,
                       last_error = ?,
                       last_checked_at = ?
                 WHERE id = ?
                """,
                (streak, cd_str, tot_req, tot_fail, (error or "transport_failed")[:240], now_str, proxy_id),
            )
        conn.commit()
    finally:
        conn.close()


def probe_proxy_health(
    proxy_id: str,
    *,
    probe_url: str = "https://httpbin.org/ip",
    timeout: float = 8.0,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """对单条代理执行真实连通性与出口 IP 探测，并更新健康状态。"""
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        row = conn.execute("SELECT * FROM proxy_nodes WHERE id = ?", (proxy_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"ok": False, "error": "代理节点不存在"}

    t0 = time.perf_counter()
    try:
        with httpx.Client(proxy=row["proxy_url"], verify=False, timeout=timeout, follow_redirects=True) as client:
            r = client.get(probe_url)
            lat = int((time.perf_counter() - t0) * 1000)
            exit_ip = ""
            try:
                j = r.json()
                if isinstance(j, dict):
                    exit_ip = str(j.get("origin") or j.get("ip") or "").split(",")[0].strip()
            except Exception:
                exit_ip = ""
            ok = r.status_code < 500
            report_proxy_outcome(proxy_id, ok=ok, latency_ms=lat, exit_ip=exit_ip, db_path=db_path)
            return {"ok": ok, "id": proxy_id, "status_code": r.status_code, "latency_ms": lat, "exit_ip": exit_ip}
    except Exception as exc:
        lat = int((time.perf_counter() - t0) * 1000)
        report_proxy_outcome(proxy_id, ok=False, latency_ms=lat, error=str(exc), db_path=db_path)
        return {"ok": False, "id": proxy_id, "latency_ms": lat, "error": str(exc)[:240]}


def record_task_egress_receipt(
    task_id: str,
    *,
    egress_mode: str = "direct",
    proxy_id: str = "",
    masked_endpoint: str = "direct",
    exit_ip: str = "",
    db_path: str | Path | None = None,
) -> None:
    """记录任务的真实出网出口回执（幂等累加请求次数）。"""
    if not task_id:
        return
    now_str = datetime.now(timezone.utc).isoformat()
    ep = (masked_endpoint or "direct")[:240]
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    try:
        _ensure_proxy_tables(conn)
        conn.execute(
            """
            INSERT INTO task_egress_receipts (
                id, task_id, egress_mode, proxy_id, masked_endpoint, exit_ip, request_count, first_used_at, last_used_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(task_id, masked_endpoint) DO UPDATE SET
                request_count = task_egress_receipts.request_count + 1,
                exit_ip = CASE WHEN excluded.exit_ip != '' THEN excluded.exit_ip ELSE task_egress_receipts.exit_ip END,
                last_used_at = excluded.last_used_at
            """,
            (uuid.uuid4().hex, task_id, egress_mode[:20], proxy_id[:40], ep, (exit_ip or "")[:64], now_str, now_str),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def list_task_egress_receipts(task_id: str, *, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    if not task_id:
        return []
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_proxy_tables(conn)
        rows = conn.execute(
            "SELECT * FROM task_egress_receipts WHERE task_id = ? ORDER BY last_used_at DESC",
            (task_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def import_proxies_from_subscription_url(
    subscription_url: str,
    *,
    label_prefix: str = "sub",
    timeout: float = 12.0,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """从远程 Clash / Base64 / URI 订阅链接拉取并导入可用代理节点。"""
    sub_url = (subscription_url or "").strip()
    if not sub_url.startswith(("http://", "https://")):
        return {"ok": False, "error": "订阅地址必须以 http:// 或 https:// 开头"}
    try:
        from app.tools.netguard import assert_safe_outbound_url

        sub_url = assert_safe_outbound_url(sub_url)
        with httpx.Client(timeout=timeout, verify=False, follow_redirects=True, headers={"User-Agent": "ClashForWindows/0.20.39"}) as client:
            resp = client.get(sub_url)
            if resp.status_code >= 400:
                return {"ok": False, "error": f"拉取订阅返回 HTTP {resp.status_code}"}
            text = resp.text
    except Exception as exc:
        return {"ok": False, "error": f"拉取订阅失败：{exc}"}

    return import_proxies(text, label_prefix=label_prefix, db_path=db_path)


def probe_all_proxies(
    *,
    probe_url: str = "https://httpbin.org/ip",
    timeout: float = 6.0,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """并发批量检测池中所有启用代理的延迟与出口 IP。"""
    from concurrent.futures import ThreadPoolExecutor

    nodes = [n for n in list_proxies(db_path=db_path) if n.get("enabled")]
    if not nodes:
        return {"ok": True, "tested": 0, "alive": 0, "results": []}

    def _one(nid: str) -> dict[str, Any]:
        return probe_proxy_health(nid, probe_url=probe_url, timeout=timeout, db_path=db_path)

    with ThreadPoolExecutor(max_workers=min(8, len(nodes))) as pool:
        results = list(pool.map(lambda n: _one(n["id"]), nodes[:40]))

    alive_cnt = sum(1 for r in results if r.get("ok"))
    return {"ok": True, "tested": len(results), "alive": alive_cnt, "results": results}
