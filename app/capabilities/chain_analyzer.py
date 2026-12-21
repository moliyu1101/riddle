"""Graph-Based Multi-Hop Risk Chain Synthesizer.

Correlates isolated low/medium-severity facts into prioritized multi-step
verification plans (e.g., config/secret leak -> privileged token/admin access,
SSRF -> internal metadata/service, arbitrary file read -> session key forgery).
"""
from __future__ import annotations

from typing import Any

_CHAIN_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "secret_to_admin_access",
        "title": "配置/密钥泄露 → 身份签发/后台接管链",
        "severity": "critical",
        "requires": (("config_leak", "secret_leak", "sourcemap_secret", "env_exposure"), ("admin_panel", "jwt_auth", "api_auth", "login_endpoint")),
        "steps": [
            "提取泄露的密钥/凭据/数据源配置并核验有效期",
            "结合后台入口或 JWT/Session 签名机制验证是否可获取高权会话",
            "以只读方式访问受限管理接口实证边界穿透",
        ],
    },
    {
        "id": "ssrf_to_internal_pivot",
        "title": "SSRF 带外探测 → 内网元数据/服务访问链",
        "severity": "critical",
        "requires": (("ssrf", "webhook_oob", "url_fetch"), ("internal_service", "cloud_metadata", "redis", "actuator")),
        "steps": [
            "确认 SSRF 回连稳定性与协议支持范围",
            "在授权边界内验证内网只读管理端点或元数据访问",
            "评估返回敏感信息级别并输出最小影响证明",
        ],
    },
    {
        "id": "file_read_to_session_forgery",
        "title": "任意文件读取 → 应用密钥提取 → 会话伪造链",
        "severity": "critical",
        "requires": (("path_traversal", "file_read", "lfi"), ("jwt_auth", "session_cookie", "secret_leak")),
        "steps": [
            "读取应用配置文件或签名私钥验证真实越界范围",
            "离线验证签名算法与密钥一致性（不修改线上状态）",
            "使用合成测试身份核验服务端是否接受伪造令牌",
        ],
    },
    {
        "id": "low_priv_signup_to_idor",
        "title": "自助注册低权入口 → 业务对象越权访问链",
        "severity": "high",
        "requires": (("open_registration", "signup"), ("idor", "order_api", "export_api", "user_profile")),
        "steps": [
            "建立两个低影响测试账号并固化隔离会话",
            "运行 AuthZ Matrix 交叉重放验证水平/垂直隔离",
            "记录最小敏感字段差异与复现 Spec",
        ],
    },
)


def _normalize_fact_tags(facts: list[dict[str, Any]]) -> dict[str, list[str]]:
    by_tag: dict[str, list[str]] = {}
    for f in facts:
        label = str(f.get("title") or f.get("label") or f.get("summary") or f.get("kind") or "")[:140]
        raw_tags = f.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = [raw_tags]
        tags = {str(t).strip().lower() for t in raw_tags if t}
        kind = str(f.get("kind") or "").strip().lower()
        if kind:
            tags.add(kind)
        low = label.lower()
        keyword_map = {
            "config_leak": ("actuator", "/env", "config", "配置泄露", "application.yml"),
            "secret_leak": ("secret", "ak/sk", "api_key", "private key", "密钥", "token leak"),
            "sourcemap_secret": ("sourcemap", ".js.map"),
            "admin_panel": ("admin", "后台", "manage", "console", "audit-logs"),
            "jwt_auth": ("jwt", "bearer", "alg=none"),
            "ssrf": ("ssrf", "webhook"),
            "internal_service": ("internal", "redis", "metadata", "169.254", "内网"),
            "path_traversal": ("traversal", "arbitrary file", "任意文件", "../"),
            "open_registration": ("register", "signup", "注册"),
            "idor": ("idor", "越权", "order", "tenant"),
        }
        for tag, kws in keyword_map.items():
            if any(k in low for k in kws):
                tags.add(tag)
        for t in tags:
            by_tag.setdefault(t, []).append(label)
    return by_tag


def synthesize_risk_chains(facts: list[dict[str, Any]]) -> dict[str, Any]:
    """Correlate isolated facts into ranked multi-hop verification chains."""
    tag_index = _normalize_fact_tags(facts)
    chains: list[dict[str, Any]] = []
    for rule in _CHAIN_RULES:
        group_a, group_b = rule["requires"]
        hits_a = [lbl for t in group_a for lbl in tag_index.get(t, [])]
        hits_b = [lbl for t in group_b for lbl in tag_index.get(t, [])]
        if hits_a and hits_b:
            chains.append({
                "chain_id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "score": 95 if rule["severity"] == "critical" else 80,
                "supporting_facts": list(dict.fromkeys(hits_a + hits_b))[:8],
                "verification_steps": list(rule["steps"]),
            })
    chains.sort(key=lambda c: -int(c["score"]))
    return {
        "ok": True,
        "facts_analyzed": len(facts),
        "chains_found": len(chains),
        "chains": chains,
        "discovered_tags": sorted(tag_index.keys()),
    }
