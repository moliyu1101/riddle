"""内网只读侦察与横向路径建议：把端口/AD 探测结果转成受控只读计划。

- 仅输出只读 / confirm 门控的下一步建议与工具调用参数，不自动执行爆破、写入或横向移动；
- AD 结果按端口组合给出匿名 LDAP 枚举、Kerberos/委派/ACL 风险自查建议；
- 输出包含每一步的证据标准与停止条件，便于智能体自主推进。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

from typing import Any

_PORT_PLAYBOOK: dict[int, dict[str, Any]] = {
    445: {"service": "SMB", "tools": ["protocol_enumerate", "service_auth_check"],
          "steps": ["只读检查 SMB 匿名/来宾会话与共享列表（不写入、不删除）",
                    "使用凭据保险库中的授权角色做最小只读连接验证"],
          "evidence": "匿名可列共享或可读文件名列表（脱敏）", "risk": "read_only"},
    139: {"service": "NetBIOS/SMB", "tools": ["protocol_enumerate", "service_auth_check"],
          "steps": ["确认 SMB 共享与主机名信息"], "evidence": "共享/主机信息", "risk": "read_only"},
    5985: {"service": "WinRM", "tools": ["service_auth_check", "active_protocol_enum"],
           "steps": ["只使用授权凭据探测 WinRM 只读管理能力（如 whoami/主机信息）"],
           "evidence": "授权凭据只读命令回显", "risk": "confirm_gated"},
    5986: {"service": "WinRM-TLS", "tools": ["service_auth_check"],
           "steps": ["确认 TLS WinRM 可达性与认证方式"], "evidence": "协议响应特征", "risk": "read_only"},
    389: {"service": "LDAP", "tools": ["protocol_enumerate", "service_auth_check", "audit_ad_domain"],
          "steps": ["检查 LDAP 匿名绑定与根 DSE 信息（只读 base search）",
                    "确认是否可匿名枚举命名上下文/用户属性"],
          "evidence": "匿名绑定成功或返回目录信息", "risk": "read_only"},
    636: {"service": "LDAPS", "tools": ["service_auth_check"],
          "steps": ["确认 LDAPS 可达性与证书信息"], "evidence": "TLS 握手与证书主题", "risk": "read_only"},
    88: {"service": "Kerberos", "tools": ["audit_ad_domain", "protocol_enumerate"],
         "steps": ["确认域控 Kerberos 服务；记录域信息供后续授权枚举",
                   "仅使用授权凭据检查可匿名/默认可枚举的用户与 SPN 线索（不含离线破解）"],
         "evidence": "域信息/KDC 响应特征（需授权）", "risk": "read_only"},
    3268: {"service": "GlobalCatalog", "tools": ["protocol_enumerate"],
           "steps": ["检查全局编录只读可达性"], "evidence": "目录服务响应", "risk": "read_only"},
    3389: {"service": "RDP", "tools": ["service_auth_check"],
           "steps": ["仅确认 RDP 服务可达与 NLA 要求，不进行口令尝试"],
           "evidence": "服务可达性/NLA 提示", "risk": "read_only"},
    22: {"service": "SSH", "tools": ["ssh_exec", "service_auth_check"],
         "steps": ["仅使用授权凭据做只读命令（id/hostname）验证", "记录 banner 与认证方式"],
         "evidence": "授权凭据只读回显", "risk": "confirm_gated"},
    6379: {"service": "Redis", "tools": ["protocol_enumerate", "active_protocol_enum"],
           "steps": ["只读 INFO/SCAN 检查未授权访问"], "evidence": "返回 Redis 版本/键样本", "risk": "read_only"},
    3306: {"service": "MySQL", "tools": ["active_protocol_enum"],
           "steps": ["仅用授权凭据做只读 SHOW DATABASES/SELECT 1"], "evidence": "只读查询结果", "risk": "read_only"},
    5432: {"service": "PostgreSQL", "tools": ["active_protocol_enum"],
           "steps": ["仅用授权凭据做只读 version()/current_user 查询"], "evidence": "只读查询结果", "risk": "read_only"},
    9200: {"service": "Elasticsearch", "tools": ["protocol_enumerate"],
           "steps": ["只读 _cat/nodes 与 _cat/indices 检查未授权访问"], "evidence": "索引/节点列表", "risk": "read_only"},
    2375: {"service": "DockerAPI", "tools": ["protocol_enumerate"],
           "steps": ["只读 /version 与 /containers/json 检查未授权"], "evidence": "容器/版本信息", "risk": "read_only"},
}


def _step_actions(host: str, port: int, service: str) -> list[dict[str, Any]]:
    """把只读计划步骤映射为可执行工具动作（仅在人工审批通过后由执行器调用）。"""
    svc = str(service or "").strip().lower()
    acts: list[dict[str, Any]] = []
    map_enum = {"redis": "redis", "elasticsearch": "elasticsearch", "ldap": "ldap",
                "dockerapi": "docker_api", "docker_api": "docker_api", "mysql": "mysql", "postgresql": "postgresql"}
    map_probe = {"redis": "redis", "mysql": "mysql", "postgresql": "postgresql", "elasticsearch": "elasticsearch",
                 "ldap": "ldap", "ssh": "ssh", "dockerapi": "docker_api"}
    enum_svc = map_enum.get(svc)
    probe_svc = map_probe.get(svc)
    if enum_svc == "ldap":
        acts.append({"tool": "protocol_enumerate", "args": {"service": "ldap", "port": port}, "read_only": True})
    elif enum_svc and enum_svc in ("redis", "elasticsearch", "docker_api"):
        acts.append({"tool": "protocol_enumerate", "args": {"service": enum_svc, "port": port}, "read_only": True})
    if probe_svc:
        acts.append({"tool": "service_auth_check", "args": {"service": probe_svc, "port": port}, "read_only": True})
    if svc in ("redis", "mysql", "postgresql", "ldap"):
        acts.append({"tool": "active_protocol_enum", "args": {"service": svc, "port": port},
                     "read_only": True, "requires_credential": True})
    if svc == "ssh":
        acts.append({"tool": "ssh_exec", "args": {"port": port, "command": "id"},
                     "read_only": False, "requires_credential": True, "note": "需人工审批后使用授权凭据执行只读命令"})
    return acts


def plan_internal_recon(
    *,
    host: str,
    ports: list[int] | None = None,
    ad_result: dict[str, Any] | None = None,
    credentials_roles: list[str] | None = None,
    max_steps: int = 12,
) -> dict[str, Any]:
    """根据开放端口与 AD 审计结果生成只读内网侦察计划。"""
    h = str(host or "").strip()
    if not h:
        return {"ok": False, "error": "host 不能为空"}
    port_list: list[int] = []
    for p in ports or []:
        try:
            port_list.append(int(p))
        except (TypeError, ValueError):
            continue
    if ad_result and isinstance(ad_result, dict):
        for p in ad_result.get("open_ports") or []:
            try:
                port_list.append(int(p))
            except (TypeError, ValueError):
                continue
    port_list = sorted(set(port_list))
    steps: list[dict[str, Any]] = []
    seen_services: set[str] = set()
    for p in port_list:
        pb = _PORT_PLAYBOOK.get(p)
        if not pb or pb["service"] in seen_services:
            continue
        seen_services.add(pb["service"])
        steps.append({
            "step_id": f"port_{p}_{pb['service'].lower()}",
            "port": p, "service": pb["service"], "risk": pb["risk"],
            "tools": list(pb["tools"]), "steps": list(pb["steps"]),
            "actions": _step_actions(h, p, pb["service"]),
            "evidence": pb["evidence"],
            "stop_when": "只读证据足够即停；禁止写入/删除/批量拉取或口令爆破",
            "requires_credential": pb["risk"] == "confirm_gated",
        })

    ad_suggestions: list[dict[str, Any]] = []
    ads = ad_result if isinstance(ad_result, dict) else {}
    if ads.get("ok"):
        if ads.get("is_likely_dc") or 88 in port_list:
            ad_suggestions.append({
                "id": "ad_domain_recon",
                "title": "域控只读侦察（授权范围内）",
                "steps": [
                    "记录域 FQDN/主机名/站点线索（LDAP 根 DSE 或 DNS SRV 公开信息）",
                    "使用授权凭据做最小只读查询确认命名上下文与可读对象（不导出全员数据）",
                ],
                "tools": ["protocol_enumerate", "audit_ad_domain", "active_protocol_enum"],
                "evidence": "域信息/命名上下文只读响应（脱敏）",
                "stop_when": "不进行离线破解、不导出大规模用户/凭据哈希",
            })
        if ads.get("ldap_anonymous_bind"):
            ad_suggestions.append({
                "id": "ldap_anonymous_enum",
                "title": "LDAP 匿名绑定可读（高价值只读证据）",
                "steps": [
                    "仅做一次 base/子树 scope 的只读查询（如 namingContexts、少量用户属性样例）",
                    "确认泄露属性字段名与样例数量后立即停止",
                ],
                "tools": ["protocol_enumerate", "service_auth_check"],
                "evidence": "匿名绑定成功并返回目录条目（保留脱敏样例）",
                "stop_when": "严禁批量导出目录数据",
            })
        if any(p in port_list for p in (88, 389, 445)):
            ad_suggestions.append({
                "id": "ad_risk_selfcheck",
                "title": "AD 常见风险自查（仅授权凭据，只读）",
                "steps": [
                    "检查是否存在可匿名/低权限读取的 SPN 线索（Kerberoast 风险自评，不做离线破解）",
                    "检查委派与 ACL 异常路径建议人工复核（仅记录线索，不修改任何目录对象）",
                ],
                "tools": ["active_protocol_enum"],
                "evidence": "风险线索列表（对象类型/属性名，不含敏感凭据）",
                "stop_when": "不修改 ACL/委派/成员关系，不创建任何域对象",
            })

    roles = [str(r) for r in (credentials_roles or []) if str(r).strip()]
    return {
        "ok": True,
        "host": h,
        "ports": port_list,
        "steps": steps[: max(1, min(int(max_steps or 12), 30))],
        "ad_suggestions": ad_suggestions[:6],
        "credential_roles": roles,
        "discipline": [
            "仅执行只读协议核验；写操作/监听/隧道必须显式 confirm 并遵守租约",
            "使用凭据保险库中的授权角色；连续认证失败触发熔断，禁止口令爆破",
            "所有请求受 Program Profile 白名单/限速/出网守卫约束",
        ],
    }


def internal_recon_block(plan: dict[str, Any]) -> str:
    """将侦察计划压缩为 Worker 提示块。"""
    if not plan or not plan.get("ok"):
        return ""
    lines = [f"# 内网只读侦察计划（{plan.get('host')}）"]
    for st in (plan.get("steps") or [])[:8]:
        lines.append(f"- [{st['service']}:{st['port']}] {st['steps'][0]}（工具：{', '.join(st['tools'])}）")
        lines.append(f"  证据：{st['evidence']}；停止：{st['stop_when']}")
    for ad in plan.get("ad_suggestions") or []:
        lines.append(f"- [AD] {ad['title']}：{ad['steps'][0]}（工具：{', '.join(ad['tools'])}）")
    lines.append("- 纪律：" + "；".join(plan.get("discipline") or []))
    return "\n".join(lines) + "\n\n"


# ===========================================================================
# 人工审批后执行：计划申请 → 人工批准 → 审批有效期内执行只读/受控动作
# ===========================================================================

import hashlib as _hashlib
import json as _json
import sqlite3 as _sqlite3
import uuid as _uuid
from datetime import datetime as _dt, timedelta as _td, timezone as _tz
from pathlib import Path as _Path

_APPROVAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS internal_recon_approvals (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    plan_sha TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    plan_json TEXT NOT NULL DEFAULT '{}',
    ttl_seconds INTEGER NOT NULL DEFAULT 3600,
    expires_at TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
"""


def _recon_db_path(db_path: str | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.fusion import traffic_ledger

        p = str(getattr(traffic_ledger, "DB_PATH", "") or "")
        if p:
            return p
    except Exception:
        pass
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


def _approval_conn(db_path: str | None = None):
    path = _recon_db_path(db_path)
    if not path:
        return None
    try:
        conn = _gateway_connect(path, timeout=6.0)
        conn.row_factory = _sqlite3.Row
        conn.executescript(_APPROVAL_SCHEMA)
        return conn
    except Exception:
        return None


def _approval_dto(row: Any) -> dict[str, Any]:
    try:
        plan = _json.loads(row["plan_json"] or "{}")
    except Exception:
        plan = {}
    return {
        "id": row["id"], "task_id": row["task_id"] or "", "host": row["host"] or "",
        "plan_sha": row["plan_sha"] or "", "status": row["status"] or "",
        "plan": plan, "ttl_seconds": int(row["ttl_seconds"] or 0), "expires_at": row["expires_at"] or "",
        "note": row["note"] or "", "created_at": row["created_at"] or "",
        "decided_at": row["decided_at"] or "", "updated_at": row["updated_at"] or "",
        "expired": False,
    }


def request_internal_recon_approval(
    host: str,
    *,
    task_id: str = "",
    ports: list[int] | None = None,
    ad_result: dict[str, Any] | None = None,
    credentials_roles: list[str] | None = None,
    ttl_seconds: int = 3600,
    db_path: str | None = None,
) -> dict[str, Any]:
    """生成内网侦察执行计划并写入待人工审批台账（不执行任何动作）。"""
    plan = plan_internal_recon(
        host=host, ports=ports, ad_result=ad_result, credentials_roles=credentials_roles,
    )
    if not plan.get("ok"):
        return plan
    aid = _uuid.uuid4().hex[:12]
    now = _dt.now(_tz.utc).isoformat()
    plan_json = _json.dumps(plan, ensure_ascii=False, sort_keys=True)
    sha = _hashlib.sha256(plan_json.encode("utf-8")).hexdigest()[:32]
    conn = _approval_conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    try:
        conn.execute(
            "INSERT INTO internal_recon_approvals (id, task_id, host, plan_sha, status, plan_json,"
            " ttl_seconds, expires_at, note, created_at, decided_at, updated_at)"
            " VALUES (?, ?, ?, ?, 'pending', ?, ?, '', '', ?, '', ?)",
            (aid, str(task_id or ""), str(plan.get("host") or ""), sha, plan_json,
             max(60, min(int(ttl_seconds or 3600), 86400)), now, now),
        )
        conn.commit()
        return {
            "ok": True, "approval_id": aid, "status": "pending", "host": plan.get("host"),
            "plan_sha": sha, "plan": plan,
            "note": "需人工审批：POST /api/p4/internal-recon/approvals/{id}/decide approve=true 后方可执行",
        }
    finally:
        conn.close()


def get_internal_recon_approval(approval_id: str, *, db_path: str | None = None) -> dict[str, Any] | None:
    conn = _approval_conn(db_path)
    if conn is None:
        return None
    try:
        row = conn.execute("SELECT * FROM internal_recon_approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            return None
        dto = _approval_dto(row)
        if dto["status"] == "approved" and dto["expires_at"]:
            try:
                exp = _dt.fromisoformat(str(dto["expires_at"]).replace("Z", "+00:00"))
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=_tz.utc)
                dto["expired"] = exp <= _dt.now(_tz.utc)
            except Exception:
                dto["expired"] = False
        return dto
    finally:
        conn.close()


def list_internal_recon_approvals(*, status: str = "", db_path: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    conn = _approval_conn(db_path)
    if conn is None:
        return []
    try:
        if status:
            rows = conn.execute(
                "SELECT * FROM internal_recon_approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                (status, max(1, min(int(limit or 50), 200))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM internal_recon_approvals ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit or 50), 200)),),
            ).fetchall()
        return [_approval_dto(r) for r in rows]
    finally:
        conn.close()


def decide_internal_recon_approval(
    approval_id: str,
    *,
    approve: bool,
    note: str = "",
    ttl_seconds: int | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """人工审批入口：approve=True 才允许在有效期内执行计划。"""
    conn = _approval_conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    now_dt = _dt.now(_tz.utc)
    now = now_dt.isoformat()
    try:
        row = conn.execute("SELECT * FROM internal_recon_approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": "审批项不存在"}
        if str(row["status"]) in ("approved", "rejected"):
            return {"ok": True, "already_decided": True, "approval": _approval_dto(row)}
        ttl = max(60, min(int(ttl_seconds or row["ttl_seconds"] or 3600), 86400))
        new_status = "approved" if approve else "rejected"
        expires_at = (now_dt + _td(seconds=ttl)).isoformat() if approve else ""
        conn.execute(
            "UPDATE internal_recon_approvals SET status = ?, ttl_seconds = ?, expires_at = ?, note = ?,"
            " decided_at = ?, updated_at = ? WHERE id = ?",
            (new_status, ttl, expires_at, str(note or "")[:300], now, now, approval_id),
        )
        conn.commit()
        row2 = conn.execute("SELECT * FROM internal_recon_approvals WHERE id = ?", (approval_id,)).fetchone()
        return {"ok": True, "approval": _approval_dto(row2)}
    finally:
        conn.close()


def execute_internal_recon_plan(
    executor: Any,
    approval_id: str,
    *,
    step_ids: list[str] | None = None,
    credentials: dict[str, Any] | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """在人工审批通过且未过期时执行计划中的受控动作（仍受 Program Profile/护栏约束）。"""
    approval = get_internal_recon_approval(approval_id, db_path=db_path)
    if approval is None:
        return {"ok": False, "error": "审批项不存在"}
    if approval["status"] != "approved":
        return {
            "ok": False, "approval_required": True, "status": approval["status"],
            "error": f"人工审批未通过（当前状态 {approval['status']}），禁止执行",
        }
    if approval.get("expired"):
        return {"ok": False, "expired": True, "error": "审批已过期，请重新申请"}
    host = str(approval.get("host") or "")
    creds = dict(credentials or {})
    wanted = {str(x) for x in (step_ids or []) if str(x)}
    steps = list(((approval.get("plan") or {}).get("steps")) or [])
    if wanted:
        steps = [s for s in steps if str(s.get("step_id") or "") in wanted]
    executed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for st in steps:
        actions = st.get("actions") or []
        if not actions:
            skipped.append({"step_id": st.get("step_id"), "service": st.get("service"),
                            "reason": "该端口暂无可调用的内置只读动作（可经审批后使用外部工具）"})
            continue
        for act in actions:
            tool = str(act.get("tool") or "")
            args = dict(act.get("args") or {})
            if act.get("requires_credential"):
                if tool == "ssh_exec":
                    if not creds.get("username"):
                        skipped.append({"step_id": st.get("step_id"), "tool": tool, "reason": "缺少授权凭据（需人工审批后传入 credentials）"})
                        continue
                    args.update({
                        "username": str(creds.get("username") or ""),
                        "password": str(creds.get("password") or ""),
                        "key_path": str(creds.get("key_path") or ""),
                        "command": str(creds.get("command") or args.get("command") or "id"),
                        "confirm": True,
                    })
                elif tool == "active_protocol_enum":
                    if not creds.get("username"):
                        skipped.append({"step_id": st.get("step_id"), "tool": tool, "reason": "缺少授权凭据"})
                        continue
                    args.update({
                        "username": str(creds.get("username") or ""),
                        "password": str(creds.get("password") or ""),
                        "database": str(creds.get("database") or ""),
                    })
            fn = getattr(executor, tool, None)
            if not callable(fn):
                skipped.append({"step_id": st.get("step_id"), "tool": tool, "reason": "执行器缺少对应工具方法"})
                continue
            try:
                res = fn(host=host, **args)
            except TypeError:
                try:
                    res = fn(host, **args)
                except Exception as exc:  # noqa: BLE001
                    res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            except Exception as exc:  # noqa: BLE001
                res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            executed.append({
                "step_id": st.get("step_id"), "tool": tool, "service": st.get("service"),
                "port": st.get("port"), "result": res,
            })
    return {
        "ok": True,
        "approval_id": approval_id,
        "host": host,
        "executed_count": len(executed),
        "skipped_count": len(skipped),
        "results": executed,
        "skipped": skipped,
    }


def execute_internal_recon(
    approval_id: str,
    *,
    step_ids: list[str] | None = None,
    credentials: dict[str, Any] | None = None,
    db_path: str | None = None,
    executor: Any = None,
    task_id: str = "",
) -> dict[str, Any]:
    """API/后台入口：自动构造受 Program Profile 约束的执行器并执行已审批计划。"""
    approval = get_internal_recon_approval(approval_id, db_path=db_path)
    if approval is None:
        return {"ok": False, "error": "审批项不存在"}
    if approval["status"] != "approved":
        return {"ok": False, "approval_required": True, "status": approval["status"],
                "error": f"人工审批未通过（当前状态 {approval['status']}），禁止执行"}
    if approval.get("expired"):
        return {"ok": False, "expired": True, "error": "审批已过期，请重新申请"}
    if executor is not None:
        return execute_internal_recon_plan(
            executor, approval_id, step_ids=step_ids, credentials=credentials, db_path=db_path,
        )
    host = str(approval.get("host") or "")
    tid = task_id or str(approval.get("task_id") or "")
    prof: dict[str, Any] = {}
    path = _recon_db_path(db_path)
    if tid and path and _Path(path).exists():
        try:
            conn = _gateway_connect(path, timeout=5.0)
            conn.row_factory = _sqlite3.Row
            try:
                row = conn.execute("SELECT program_profile FROM tasks WHERE id = ?", (tid,)).fetchone()
                if row is not None and row["program_profile"]:
                    val = _json.loads(row["program_profile"])
                    if isinstance(val, dict):
                        prof = val
            finally:
                conn.close()
        except Exception:
            prof = {}
    from app.tools.executor import ToolExecutor

    ex = ToolExecutor(
        host, work_dir=str(_Path(path).resolve().parent / "recon_work") if path else None,
        task_id=tid, program_profile=prof, db_path_override=db_path,
    )
    try:
        return execute_internal_recon_plan(
            ex, approval_id, step_ids=step_ids, credentials=credentials, db_path=db_path,
        )
    finally:
        try:
            ex.close_http_client()
        except Exception:
            pass
