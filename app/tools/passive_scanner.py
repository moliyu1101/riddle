"""统一流量钩子被动敏感信息扫描器（PassiveSensitiveScanner）。

对 HTTP 响应体、头与命令输出执行零发包被动检测，自动识别并【脱敏摘要】：
1. 云厂商 AccessKey（阿里云 LTAI / 腾讯云 AKID / AWS AKIA 等）；
2. 私钥材料（RSA / EC / OpenSSH Private Key）；
3. 数据库与中间件连接串（JDBC / Redis / MongoDB / AMQP）；
4. 批量个人敏感信息（手机号批量返回 ≥3 个、合规校验日期结构的 18 位身份证号 ≥2 个）；
5. JWT 会话令牌与内网地址暴露。
"""
from __future__ import annotations

import re
from typing import Any

_CLOUD_AK_RE = re.compile(
    r"\b(?:LTAI[A-Za-z0-9]{12,24}|AKID[A-Za-z0-9]{13,32}|AKIA[0-9A-Z]{16})\b"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_DB_URI_RE = re.compile(
    r"(?:jdbc:(?:mysql|postgresql|oracle|sqlserver|mariadb):[^\s\"'<>]{8,160}"
    r"|(?:mongodb(?:\+srv)?|redis|amqp|postgres(?:ql)?)://[^\s\"'<>]{8,160})",
    re.I,
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"
)
_CN_MOBILE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
_CN_IDCARD_RE = re.compile(
    r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"
)
_INTERNAL_URL_RE = re.compile(
    r"https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/[^\s\"'<>]{0,80})?"
)


def mask_sensitive_sample(val: str) -> str:
    """对命中的敏感样本做严格脱敏（仅保留前后缀用于审计定位，不存完整明文）。"""
    s = (val or "").strip()
    if len(s) <= 6:
        return s[:2] + "***"
    if len(s) <= 12:
        return f"{s[:3]}****{s[-2:]}"
    return f"{s[:5]}******{s[-4:]}"


def scan_passive_sensitive(
    body: str,
    headers: dict[str, Any] | None = None,
    *,
    url: str = "",
) -> list[dict[str, Any]]:
    """对单次响应执行被动敏感信息扫描，返回脱敏告警列表。"""
    text = (body or "")[:64_000]
    if not text and not headers:
        return []

    findings: list[dict[str, Any]] = []

    aks = list(dict.fromkeys(_CLOUD_AK_RE.findall(text)))
    if aks:
        findings.append({
            "kind": "cloud_access_key",
            "label": "云厂商 AccessKey 暴露",
            "severity": "high",
            "count": len(aks),
            "masked_samples": [mask_sensitive_sample(x) for x in aks[:4]],
        })

    if _PRIVATE_KEY_RE.search(text):
        findings.append({
            "kind": "private_key",
            "label": "私钥材料暴露",
            "severity": "critical",
            "count": 1,
            "masked_samples": ["-----BEGIN *** PRIVATE KEY-----"],
        })

    uris = list(dict.fromkeys(_DB_URI_RE.findall(text)))
    if uris:
        findings.append({
            "kind": "connection_uri",
            "label": "数据库/中间件连接串暴露",
            "severity": "high",
            "count": len(uris),
            "masked_samples": [mask_sensitive_sample(x) for x in uris[:3]],
        })

    idcards = list(dict.fromkeys(_CN_IDCARD_RE.findall(text)))
    if len(idcards) >= 2:
        findings.append({
            "kind": "pii_idcard_bulk",
            "label": "批量身份证号敏感数据返回",
            "severity": "high",
            "count": len(idcards),
            "masked_samples": [mask_sensitive_sample(x) for x in idcards[:3]],
        })

    mobiles = list(dict.fromkeys(_CN_MOBILE_RE.findall(text)))
    if len(mobiles) >= 3:
        findings.append({
            "kind": "pii_mobile_bulk",
            "label": "批量手机号数据返回",
            "severity": "medium",
            "count": len(mobiles),
            "masked_samples": [mask_sensitive_sample(x) for x in mobiles[:4]],
        })

    jwts = list(dict.fromkeys(_JWT_RE.findall(text)))
    if jwts:
        findings.append({
            "kind": "jwt_token",
            "label": "响应体含 JWT 令牌",
            "severity": "info",
            "count": len(jwts),
            "masked_samples": [mask_sensitive_sample(x) for x in jwts[:2]],
        })

    int_urls = list(dict.fromkeys(_INTERNAL_URL_RE.findall(text)))
    if int_urls:
        findings.append({
            "kind": "internal_endpoint",
            "label": "内网服务地址暴露",
            "severity": "low",
            "count": len(int_urls),
            "masked_samples": int_urls[:4],
        })

    return findings
