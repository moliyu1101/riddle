"""范围自主扩面审批三档策略与危险范围校验。

模式（``RIDDLE_SCOPE_AUTO_APPROVE`` / API 入参，默认 all）：
- ``off``：人工逐条确认（原语义）；
- ``covered``：仅当候选主机已被任务授权范围（program_profile.allowed_hosts / manual_targets）
  或企业资产范围规则覆盖时自动批准；
- ``all``：全部自动批准，但危险候选一律拒绝。

危险范围拒绝规则（任何模式均生效）：
- 公共后缀 / 通配过宽（如 ``*.com``、``*.edu.cn``、裸顶级域）；
- 公共基础设施域（GitHub/Cloudflare/Google/AWS/云元数据等）；
- 任务目标拼写变体（与任务授权根域编辑距离 ≤2 的仿冒域）；
- 网段过宽（CIDR 前缀小于 /16 公网 或 /8 私网）。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import ipaddress
import json
import os
import sqlite3
from typing import Any
from urllib.parse import urlsplit

from app.fusion.scope_guard import normalize_host, root_domain

MODES = ("off", "covered", "all")
_PUBLIC_SUFFIXES = frozenset({
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "co", "me", "tv", "cc",
    "xyz", "top", "site", "online", "app", "dev", "cloud", "tech", "store", "shop", "club", "vip",
    "cn", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "io.cn",
    "uk", "co.uk", "jp", "co.jp", "kr", "co.kr", "de", "fr", "ru", "us", "hk", "tw", "sg", "au",
})
_INFRA_DOMAINS = frozenset({
    "github.com", "githubusercontent.com", "githubassets.com", "gitlab.com",
    "cloudflare.com", "google.com", "googleapis.com", "gstatic.com",
    "amazonaws.com", "azure.com", "microsoft.com", "apple.com", "cloudfront.net",
    "aliyun.com", "aliyuncs.com", "tencentcloudapi.com", "qq.com",
    "baidu.com", "sina.com.cn", "weibo.com", "163.com", "taobao.com", "alibaba.com",
    "localhost", "127.0.0.1", "169.254.169.254", "0.0.0.0",
})


def policy_mode(mode: str | None = None) -> str:
    raw = str(mode if mode is not None else os.environ.get("RIDDLE_SCOPE_AUTO_APPROVE", "all")).strip().lower()
    if raw in ("0", "false", "off", "no", "manual"):
        return "off"
    if raw in ("covered", "cover"):
        return "covered"
    if raw in ("1", "true", "on", "yes", "all"):
        return "all"
    return "all"


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _host_suffix_match(host: str, allowed: str) -> bool:
    h = host.lower().strip(".")
    a = allowed.lower().strip(".")
    if a.startswith("*."):
        a = a[2:]
    return h == a or h.endswith("." + a)


def check_candidate_danger(url: str, task_hosts: list[str] | None = None) -> tuple[bool, str]:
    """危险候选返回 (True, 原因)；安全返回 (False, "")。"""
    raw = str(url or "").strip()
    parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
    netloc = parsed.netloc
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return True, "无法解析主机"
    if ":" in netloc and netloc.rsplit(":", 1)[-1].isdigit() is False:
        pass

    # 过宽网段（候选为 CIDR 形式，如 https://10.0.0.0/8 或 10.0.0.0/8）
    import re as _re

    m_cidr = _re.match(r"^(?:https?://)?([0-9a-fA-F:.]+)/(\d{1,3})/?$", raw)
    if m_cidr:
        try:
            net = ipaddress.ip_network(f"{m_cidr.group(1)}/{m_cidr.group(2)}", strict=False)
            min_prefix = 16 if net.version == 4 else 48
            if net.prefixlen < min_prefix:
                return True, f"网段过宽（/{net.prefixlen}）"
            return True, f"候选不应为网段形式（/{net.prefixlen}），请提供具体资产 URL"
        except Exception:
            return True, "候选包含非法网段/路径掩码"

    # 通配与公共后缀
    host_body = host[2:] if host.startswith("*.") else host
    if host_body in _PUBLIC_SUFFIXES or host_body == "":
        return True, f"公共后缀或过宽通配（{host}）"
    if host in _PUBLIC_SUFFIXES or host_body in _PUBLIC_SUFFIXES:
        return True, f"公共后缀（{host}）"
    parts = host_body.split(".")
    if len(parts) <= 1:
        return True, f"单标签主机/裸顶级域（{host}）"
    if ".".join(parts[-2:]) in _PUBLIC_SUFFIXES and len(parts) <= 2:
        return True, f"过宽根域（{host}）"

    # 公共基础设施域
    for infra in _INFRA_DOMAINS:
        if host == infra or host.endswith("." + infra):
            return True, f"公共基础设施域（{infra}）永不自动收编"

    # 任务目标拼写变体（同标签数后缀对比 + 根域对比，编辑距离 ≤2）
    cand_root = root_domain(host_body) or host_body
    for th in (task_hosts or []):
        t = normalize_host(th) or str(th or "").lower().strip(".")
        if not t or t == host or host_body == t or host_body.endswith("." + t):
            continue
        t_labels = t.split(".")
        h_labels = host_body.split(".")
        cand_suffix = ".".join(h_labels[-len(t_labels):]) if len(h_labels) >= len(t_labels) else host_body
        t_root = root_domain(t) or t
        typo = False
        if len(t) >= 6 and _edit_distance(cand_suffix, t) <= 2:
            typo = True
        if t_root != t and cand_root != t_root and len(t_root) >= 5 and _edit_distance(cand_root, t_root) <= 2:
            typo = True
        if typo:
            return True, f"疑似任务目标拼写变体（{host} ≈ {t}）"
    return False, ""


def _task_authorized_hosts(conn: sqlite3.Connection, task_row: Any) -> list[str]:
    hosts: list[str] = []
    try:
        if "program_profile" in task_row.keys() and task_row["program_profile"]:
            pp = json.loads(task_row["program_profile"]) if isinstance(task_row["program_profile"], str) else dict(task_row["program_profile"])
            hosts.extend(str(h) for h in (pp.get("allowed_hosts") or []) if str(h).strip())
    except Exception:
        pass
    try:
        mt = json.loads(task_row["manual_targets"] or "[]") if "manual_targets" in task_row.keys() else []
        for u in mt if isinstance(mt, list) else []:
            h = normalize_host(str(u))
            if h:
                hosts.append(h)
    except Exception:
        pass
    return list(dict.fromkeys(hosts))


def _company_scope_rules(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "asset_companies" not in tables:
            return []
        rules: list[dict[str, Any]] = []
        for r in conn.execute("SELECT scope_rules FROM asset_companies").fetchall():
            try:
                rs = json.loads(r[0] or "[]") if isinstance(r[0], str) else (r[0] or [])
                if isinstance(rs, list):
                    rules.extend(x for x in rs if isinstance(x, dict))
            except Exception:
                continue
        return rules
    except Exception:
        return []


def _covered_by_rules(host: str, task_hosts: list[str], company_rules: list[dict[str, Any]]) -> bool:
    for a in task_hosts:
        if _host_suffix_match(host, a):
            return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    for rule in company_rules:
        kind = str(rule.get("kind") or "").lower()
        val = str(rule.get("value") or "").strip()
        if not val:
            continue
        if kind in ("domain", "keyword") and _host_suffix_match(host, val.lstrip("*.")):
            return True
        if kind == "ip" and ip is not None and str(ip) == val:
            return True
        if kind == "cidr" and ip is not None:
            try:
                if ip in ipaddress.ip_network(val, strict=False):
                    return True
            except Exception:
                continue
    return False


def auto_approve_scope_candidates(
    task_id: str, *, mode: str | None = None, db_path: str | None = None
) -> dict[str, Any]:
    """按策略对任务 pending 候选执行自动批准/拒绝，并调用确认链路把已批准资产入队。"""
    from app.tools.firmware_auditor import confirm_task_scope_candidates, ensure_scope_candidates_schema

    eff_mode = policy_mode(mode)
    target_db = ensure_scope_candidates_schema(db_path)
    conn = _gateway_connect(target_db, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "tasks" not in tables or "task_scope_candidates" not in tables:
            return {"ok": False, "error": "必要的表不存在"}
        task_row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return {"ok": False, "error": f"任务不存在：{task_id}"}
        pending_rows = conn.execute(
            "SELECT * FROM task_scope_candidates WHERE task_id = ? AND status = 'pending'", (task_id,)
        ).fetchall()
        if not pending_rows:
            return {"ok": True, "mode": eff_mode, "auto_approved": [], "rejected": [], "pending": [], "pending_count": 0}
        task_hosts = _task_authorized_hosts(conn, task_row)
        company_rules = _company_scope_rules(conn)
    finally:
        conn.close()

    if eff_mode == "off":
        return {
            "ok": True, "mode": "off", "task_id": task_id,
            "auto_approved": [], "auto_approved_count": 0,
            "rejected": [], "rejected_count": 0,
            "pending": [str(r["url"] or "") for r in pending_rows],
            "pending_count": len(pending_rows),
            "confirm": {},
        }

    auto_approved: list[str] = []
    rejected: list[dict[str, str]] = []
    still_pending: list[str] = []
    for r in pending_rows:
        url = str(r["url"] or "")
        host = str(r["host"] or normalize_host(url) or "").lower()
        danger, reason = check_candidate_danger(url, task_hosts)
        if danger:
            rejected.append({"url": url, "reason": reason})
            continue
        if eff_mode == "off":
            still_pending.append(url)
            continue
        if eff_mode == "covered":
            if _covered_by_rules(host, task_hosts, company_rules):
                auto_approved.append(url)
            else:
                still_pending.append(url)
            continue
        auto_approved.append(url)

    confirm_res: dict[str, Any] = {}
    if auto_approved:
        confirm_res = confirm_task_scope_candidates(task_id, auto_approved, db_path=target_db)

    # 回写状态：危险 → rejected；covered 未覆盖 → 保持 pending（confirm 会误标 rejected，需恢复）
    conn = _gateway_connect(target_db, timeout=10.0)
    try:
        for rr in rejected:
            conn.execute(
                "UPDATE task_scope_candidates SET status = 'rejected' WHERE task_id = ? AND url = ?",
                (task_id, rr["url"]),
            )
        for u in still_pending:
            conn.execute(
                "UPDATE task_scope_candidates SET status = 'pending' WHERE task_id = ? AND url = ?",
                (task_id, u),
            )
        conn.commit()
    finally:
        conn.close()

    return {
        "ok": bool(confirm_res.get("ok", True)) if auto_approved else True,
        "mode": eff_mode,
        "task_id": task_id,
        "auto_approved": auto_approved,
        "auto_approved_count": len(auto_approved),
        "rejected": rejected,
        "rejected_count": len(rejected),
        "pending": still_pending,
        "pending_count": len(still_pending),
        "confirm": {k: confirm_res.get(k) for k in ("confirmed_count", "queued_targets", "seeded_intents", "error") if k in confirm_res},
    }


def scope_auto_approve_policy() -> dict[str, Any]:
    return {
        "mode": policy_mode(),
        "modes": list(MODES),
        "env_key": "RIDDLE_SCOPE_AUTO_APPROVE",
        "danger_rules": ["公共后缀/过宽通配", "公共基础设施域", "任务目标拼写变体(编辑距离≤2)", "过宽网段(CIDR)"],
    }
