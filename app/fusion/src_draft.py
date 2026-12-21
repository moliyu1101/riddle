"""SRC 漏洞提交草稿自动生成（不自动外发）：标题/影响/复现步骤/证据/修复建议/自检清单。

输入 finding 与 review，输出结构化草稿与 Markdown；敏感信息统一脱敏；
仅生成 draft 供人工确认后提交。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SEVERITY_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "严重": "严重", "高危": "高危", "中危": "中危", "低危": "低危"}
_FIX_HINTS = {
    "idor": "服务端对每个对象访问执行归属校验（基于当前会话用户与资源 owner 比对），禁止仅依赖前端隐藏或 ID 不可猜测。",
    "unauthorized": "补齐接口鉴权与最小权限校验，管理/导出类接口强制登录并校验角色，默认拒绝未授权访问。",
    "sqli": "使用参数化查询/预编译语句，禁止拼接 SQL；对输入做类型约束并统一错误页避免泄露 SQL 细节。",
    "xss": "按输出上下文做转义（HTML/属性/JS/URL），启用 CSP 并避免将用户输入插入危险 DOM sink。",
    "ssrf": "对目标地址做严格白名单与内网/元数据地址封禁，解析后校验 IP 归属并限制协议与重定向。",
    "upload": "校验文件类型/扩展名/MIME 与内容魔数，重命名存储并禁止上传目录可执行；下载接口强制鉴权。",
    "rce": "修复命令/代码注入点，避免拼接执行；对反序列化与模板输入做白名单约束，最小权限运行。",
    "info_leak": "对敏感配置/接口返回最小字段集，限制调试端点暴露并移除硬编码密钥。",
    "auth_bypass": "修复认证校验逻辑，服务端强制验证验证码/令牌/会话状态，补齐异常路径鉴权。",
}
_REDACT_PATTERNS = (
    (re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)"), r"\1****\2"),
    (re.compile(r"(?<![0-9A-Za-z])(\d{6})(\d{8})(\d{3}[\dXx])(?![0-9A-Za-z])"), r"\1********\3"),
    (re.compile(r"(?i)(LTAI[0-9A-Za-z]{4})[0-9A-Za-z]{8,}"), r"\1********"),
    (re.compile(r"(?i)(AKIA[0-9A-Z]{4})[0-9A-Z]{12,}"), r"\1********"),
)


def redact_text(text: str, limit: int = 4000) -> str:
    out = str(text or "")[:limit]
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def build_src_draft(
    finding: dict[str, Any],
    review: dict[str, Any] | None = None,
    *,
    evidence_pack: str = "",
    template: str = "generic",
) -> dict[str, Any]:
    """基于漏洞与复审信息生成 SRC 提交草稿（仅 draft，需人工确认）。"""
    f = dict(finding or {})
    rv = dict(review or f.get("review") or {})
    title = str(f.get("title") or "未命名漏洞").strip()
    vtype = str(f.get("vuln_type") or "").strip()
    url = str(f.get("target_url") or f.get("url") or "").strip()
    host = re.sub(r"^https?://", "", url).split("/", 1)[0] if url else ""
    sev_raw = str(rv.get("user_severity") or rv.get("severity_final") or f.get("severity_final") or f.get("severity_claimed") or f.get("severity") or "low").lower()
    sev_cn = _SEVERITY_CN.get(sev_raw, sev_raw)
    asset_label = host or f.get("owner") or "目标资产"
    draft_title = f"[{asset_label}] {vtype or '安全漏洞'} - {title}"[:140]
    desc = redact_text(str(f.get("description") or f.get("affected_scope") or ""), 2000)
    poc = redact_text(str(f.get("poc") or ""), 2000)
    raw_req = redact_text(str(f.get("raw_request") or f.get("poc_http") or ""), 3000)
    raw_resp = redact_text(str(f.get("raw_response") or ""), 1500)

    steps: list[str] = []
    raw_steps = f.get("steps") or f.get("reproduction_steps") or []
    if isinstance(raw_steps, str):
        raw_steps = [x.strip() for x in raw_steps.splitlines() if x.strip()]
    for i, st in enumerate(raw_steps if isinstance(raw_steps, list) else [], 1):
        if isinstance(st, dict):
            st = st.get("step") or st.get("desc") or json.dumps(st, ensure_ascii=False)
        if str(st).strip():
            steps.append(f"{i}. {redact_text(str(st), 600)}")
    if not steps:
        if url:
            steps.append(f"1. 访问目标地址：{url}")
        if raw_req:
            steps.append("2. 按下方原始请求重放请求（可使用 curl / Burp Repeater），确认响应特征：")
        if poc:
            steps.append(f"3. 使用 PoC 命令复现：{poc[:400]}")
    if not steps:
        steps.append("1. 按证据包中的原始请求与 PoC 步骤复现并观察响应差异。")

    impact = desc or f"在 {asset_label} 上存在 {vtype or '安全'} 风险，可导致未授权访问或敏感数据暴露（详见复现证据）。"
    fix_list = []
    key = (vtype or title).lower()
    for k, hint in _FIX_HINTS.items():
        if k in key:
            fix_list.append(hint)
    if not fix_list:
        fix_list.append("按最小权限原则复核接口鉴权与输入校验，补齐服务端校验并增加访问审计。")
    fix_list.append("修复后使用本报告复现步骤回归验证，确保原请求不再产生非授权结果。")

    evidence_excerpt = []
    if raw_req:
        evidence_excerpt.append("原始请求（脱敏）：\n" + raw_req[:1200])
    if raw_resp:
        evidence_excerpt.append("响应片段（脱敏）：\n" + raw_resp[:600])
    if f.get("evidence") and not evidence_excerpt:
        evidence_excerpt.append("证据摘要：" + redact_text(json.dumps(f.get("evidence"), ensure_ascii=False, default=str), 800))
    if evidence_pack:
        evidence_excerpt.append(f"完整证据包：{evidence_pack}")

    checklist = [
        "标题清晰（资产 + 漏洞类型 + 危害）",
        "复现步骤可独立照做（附原始请求/curl）",
        "证据含关键字段且已脱敏，未贴大段无关正文",
        "说明业务影响与可能扩大面",
        "修复建议具体可执行",
        "已确认非重复提交、无破坏性操作、无真实个人隐私",
    ]
    markdown = "\n".join([
        f"# {draft_title}",
        "",
        f"- 归属资产：{asset_label}",
        f"- 漏洞类型：{vtype or '-'}",
        f"- 危害等级：{sev_cn}",
        f"- 目标 URL：{url or '-'}",
        "",
        "## 影响概述",
        impact,
        "",
        "## 复现步骤",
        *steps,
        "",
        "## 证据",
        *(evidence_excerpt or ["（请从证据包补充脱敏请求/响应片段）"]),
        "",
        "## 修复建议",
        *[f"- {x}" for x in fix_list],
        "",
        "## 提交前自检",
        *[f"- [ ] {x}" for x in checklist],
        "",
        "> 状态：草稿（draft）——未自动提交，请人工确认内容与授权范围后再提交至 SRC 平台。",
    ]) + "\n"

    return {
        "ok": True,
        "status": "draft_ready",
        "requires_human_confirm": True,
        "finding_id": str(f.get("id") or ""),
        "title": draft_title,
        "asset": asset_label,
        "target_url": url,
        "vuln_type": vtype,
        "severity": sev_cn,
        "impact": impact,
        "reproduction_steps": steps,
        "evidence_excerpt": evidence_excerpt,
        "fix_suggestions": fix_list,
        "checklist": checklist,
        "markdown": markdown,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "submission_note": "本草稿不会自动外发；请人工核对脱敏、授权与去重后手动提交",
    }


def build_task_src_drafts(task_id: str, *, db_path: str | None = None, include_pending: bool = False) -> dict[str, Any]:
    """从 SQLite 读取任务已复审漏洞并生成 SRC 提交草稿列表（默认仅 accepted 且未拒绝）。"""
    if db_path:
        path = str(db_path)
    else:
        try:
            from app.db import session as _session

            path = str(getattr(_session, "DB_PATH", "") or "")
        except Exception:
            path = ""
    if not task_id or not path or not Path(path).exists():
        return {"ok": False, "error": "任务或数据库不可用", "items": [], "count": 0}
    conn = _gateway_connect(path, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "findings" not in tables or "reviews" not in tables:
            return {"ok": True, "task_id": task_id, "items": [], "count": 0}
        rows = conn.execute(
            "SELECT f.*, r.verdict AS r_verdict, r.severity_final AS r_sev, r.user_status AS r_user_status,"
            " r.user_severity AS r_user_sev, r.reviewer_notes AS r_notes"
            " FROM findings f LEFT JOIN reviews r ON r.finding_id = f.id"
            " WHERE f.task_id = ? AND f.status != 'superseded' ORDER BY f.created_at ASC",
            (task_id,),
        ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            verdict = str(d.get("r_verdict") or "")
            user_status = str(d.get("r_user_status") or "")
            if not include_pending:
                if verdict and verdict != "accepted":
                    continue
                if user_status == "rejected":
                    continue
            review = {
                "verdict": verdict, "severity_final": d.get("r_sev") or "",
                "user_status": user_status, "user_severity": d.get("r_user_sev") or "",
                "reviewer_notes": d.get("r_notes") or "",
            }
            try:
                d["evidence"] = json.loads(d.get("evidence") or "{}") if isinstance(d.get("evidence"), str) else (d.get("evidence") or {})
            except Exception:
                d["evidence"] = {}
            items.append(build_src_draft(d, review))
        return {
            "ok": True,
            "task_id": task_id,
            "count": len(items),
            "items": items[:100],
            "disclaimer": "所有条目均为可编辑草稿，不自动提交到任何外部平台",
        }
    finally:
        conn.close()
