"""SARIF 2.1.0 exporter for Riddle 1.0 verified findings & DevSecOps CI/CD gates.

Strictly enforces 'No Verified PoC, No Report': only findings with
``reproduced=True`` (and ``verdict='accepted'`` when present) are emitted.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "严重": "error",
    "high": "error",
    "高危": "error",
    "medium": "warning",
    "中危": "warning",
    "low": "note",
    "低危": "note",
    "info": "note",
}
_SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "低危": 1,
    "medium": 2,
    "中危": 2,
    "high": 3,
    "高危": 3,
    "critical": 4,
    "严重": 4,
}


def severity_rank(severity: str | None) -> int:
    return _SEVERITY_RANK.get(str(severity or "").strip().lower(), 0)


def _remediation_guidance(vuln_type: str) -> str:
    low = str(vuln_type or "").lower()
    if any(k in low for k in ("idor", "auth", "越权", "未授权")):
        return "在服务端接口统一强制校验对象归属权与角色权限中间件，禁止仅依赖前端控制或用户传入的 user_id。"
    if any(k in low for k in ("sql", "注入")):
        return "改用参数化查询 / ORM 绑定变量，严禁拼接用户输入到 SQL 语句。"
    if any(k in low for k in ("rce", "command", "命令")):
        return "避免 shell=True 或 os.system，改用固定参数数组调用并实施严格白名单校验。"
    if any(k in low for k in ("ssrf",)):
        return "对出站请求实施目标域名/IP 白名单与私网地址拦截（禁止访问 169.254.169.254 / 内网段）。"
    if any(k in low for k in ("race", "竞态")):
        return "对关键状态变更操作使用数据库事务行级锁 / 分布式锁 / 唯一幂等约束。"
    return "结合复现步骤补充服务端输入校验、权限边界与回归自动化测试用例。"


def export_findings_to_sarif(findings: list[dict[str, Any]], *, tool_version: str = "1.0.0") -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings or []:
        # Hard 'No verified PoC, no report' filter
        if not bool(f.get("reproduced")):
            continue
        verdict = str(f.get("verdict") or "accepted").lower()
        if verdict not in ("accepted", "confirmed"):
            continue

        rule_id = str(f.get("vuln_type") or "security-finding").strip().lower().replace(" ", "-")[:64] or "security-finding"
        sev = str(f.get("severity") or "medium").strip().lower()
        level = _SEVERITY_TO_LEVEL.get(sev, "warning")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"Riddle 1.0 verified finding: {rule_id}"},
                "defaultConfiguration": {"level": level},
                "help": {"text": _remediation_guidance(rule_id)},
            }

        target_url = str(f.get("target_url") or "unknown")
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{f.get('title') or rule_id} — {target_url}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_url},
                        }
                    }
                ],
                "properties": {
                    "finding_id": str(f.get("id") or ""),
                    "severity": sev,
                    "reproduced": True,
                    "evidence_digest": str(f.get("evidence_digest") or ""),
                    "remediation": _remediation_guidance(rule_id),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Riddle 1.0 Super-Agent × Swarm",
                        "version": tool_version,
                        "informationUri": "https://github.com/moliyu1101/riddle",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_task_sarif(task_id: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    ensure_schema_once(db_path)
    verified: list[dict[str, Any]] = []
    with sync_connection(db_path) as conn:
        tbls = {str(r["name"]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "findings" in tbls and "reviews" in tbls:
            rows = conn.execute(
                """
                SELECT f.id, f.title, f.vuln_type, f.target_url,
                       COALESCE(r.user_severity, r.severity_final, f.severity_claimed) AS severity,
                       r.reproduced, r.verdict
                FROM findings f JOIN reviews r ON r.finding_id = f.id
                WHERE f.task_id = ?
                  AND r.verdict = 'accepted'
                  AND r.reproduced = 1
                  AND COALESCE(r.user_status, '') != 'rejected'
                  AND COALESCE(f.status, '') != 'superseded'
                ORDER BY f.created_at DESC
                """,
                (str(task_id),),
            ).fetchall()
            verified = [dict(r) for r in rows]
    return export_findings_to_sarif(verified)
