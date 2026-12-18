"""认证专项自动检查器：JWT / OAuth-OIDC / SAML / 密码重置令牌 / 会话属性。

面向智能体自动取证：输入令牌、授权 URL、SAML XML 或重置链接即可产出结构化风险线索与最小验证建议，
不执行破坏性操作；所有 HTTP 探测仍由执行器受 Program Profile/限速/出网守卫约束。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_WEAK_JWT_SECRETS = (
    "secret", "password", "123456", "admin", "changeme", "jwt", "key", "test", "demo", "riddle",
    "your-256-bit-secret", "mysecret", "secretkey", "1234567890",
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-f]+$", re.I)
_NUM_TOKEN_RE = re.compile(r"^\d+$")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def inspect_jwt(token: str) -> dict[str, Any]:
    """离线分析 JWT：alg=none、弱 HMAC 密钥、kid/jku/x5u 注入面、claim 与过期状态。"""
    raw = str(token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    findings: list[dict[str, Any]] = []
    parts = raw.split(".")
    if len(parts) < 2 or not all(_B64URL_RE.match(p or "") for p in parts[:2]):
        return {"ok": False, "error": "不是合法的 JWT（需要 header.payload[.signature]）", "findings": []}
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", "replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", "replace"))
    except Exception as exc:
        return {"ok": False, "error": f"JWT 解码失败：{type(exc).__name__}", "findings": []}
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return {"ok": False, "error": "JWT header/payload 不是 JSON 对象", "findings": []}

    alg = str(header.get("alg") or "").strip()
    if alg.lower() == "none":
        findings.append({
            "id": "jwt_alg_none", "severity": "critical",
            "title": "JWT 使用 alg=none（可伪造任意 claims）",
            "evidence": f"header.alg={alg}", "verification": "将 header.alg 改为 none 去掉签名重放受保护接口",
        })
    if header.get("jku") or header.get("x5u"):
        findings.append({
            "id": "jwt_remote_key_url", "severity": "high",
            "title": "JWT 头携带外部密钥地址（jku/x5u）存在密钥注入风险",
            "evidence": f"jku={header.get('jku')} x5u={header.get('x5u')}",
            "verification": "确认服务端是否从 header 指定 URL 拉取公钥；若是可替换自有密钥签发 token",
        })
    kid = str(header.get("kid") or "")
    if kid and ((".." in kid) or kid.startswith("/") or "/" in kid or "\\" in kid or "'" in kid or "\"" in kid):
        findings.append({
            "id": "jwt_kid_injection", "severity": "high",
            "title": "JWT kid 含路径/注入特征",
            "evidence": f"kid={kid[:120]}", "verification": "检查 kid 是否用于文件拼接或 SQL 查询",
        })
    if alg.upper().startswith("HS") and len(parts) == 3 and parts[2]:
        sig = _b64url_decode(parts[2])
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        for secret in _WEAK_JWT_SECRETS:
            cand = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
            if hmac.compare_digest(cand, sig):
                findings.append({
                    "id": "jwt_weak_hmac_secret", "severity": "critical",
                    "title": "JWT 使用弱 HMAC 密钥签名",
                    "evidence": f"离线字典命中（secret 长度 {len(secret)}）",
                    "verification": "用该密钥重新签发伪造 claims 访问受保护接口",
                })
                break
    now_ts = int(__import__("time").time())
    exp = payload.get("exp")
    if exp is None:
        findings.append({
            "id": "jwt_no_expiry", "severity": "medium",
            "title": "JWT 缺少 exp 过期时间", "evidence": "payload.exp 缺失",
            "verification": "确认 token 是否长期有效且注销后仍可用",
        })
    else:
        try:
            if int(exp) < now_ts:
                findings.append({
                    "id": "jwt_expired", "severity": "info",
                    "title": "JWT 已过期（验证服务端是否仍接受）",
                    "evidence": f"exp={exp} now={now_ts}",
                    "verification": "重放已过期 token 到受保护接口，观察是否仍返回 200",
                })
        except (TypeError, ValueError):
            pass
    claims = {k: payload.get(k) for k in ("role", "roles", "admin", "is_admin", "uid", "user_id", "sub", "tenant") if k in payload}
    return {
        "ok": True,
        "alg": alg,
        "claims": claims,
        "expired": bool(exp is not None and str(exp).isdigit() and int(exp) < now_ts),
        "has_signature": len(parts) >= 3 and bool(parts[2]),
        "findings": findings,
        "finding_count": len(findings),
    }


def analyze_oauth_request(url: str, *, target_host: str = "", oidc: bool | None = None) -> dict[str, Any]:
    """静态检查 OAuth2/OIDC 授权请求参数风险（state/nonce/redirect_uri/PKCE/response_type）。"""
    raw = str(url or "").strip()
    if not raw:
        return {"ok": False, "error": "url 不能为空", "findings": []}
    p = urlparse(raw)
    qs = {k.lower(): v[-1] for k, v in parse_qs(p.query, keep_blank_values=True).items()}
    host = (target_host or p.hostname or "").lower().strip()
    findings: list[dict[str, Any]] = []
    rt = str(qs.get("response_type") or "").lower()
    is_oidc = bool(qs.get("scope") and "openid" in str(qs.get("scope") or "").lower()) if oidc is None else bool(oidc)
    if not qs.get("state"):
        findings.append({
            "id": "oauth_missing_state", "severity": "high",
            "title": "授权请求缺少 state 参数（存在 CSRF/账号绑定风险）",
            "evidence": raw[:240], "verification": "构造无 state 的授权回调验证是否可完成登录/绑定",
        })
    redirect_uri = str(qs.get("redirect_uri") or "")
    if redirect_uri:
        rp = urlparse(redirect_uri)
        r_host = (rp.hostname or "").lower()
        if r_host and host and r_host != host and not r_host.endswith("." + host):
            findings.append({
                "id": "oauth_external_redirect_uri", "severity": "high",
                "title": "redirect_uri 指向外部主机（检查是否任意跳转）",
                "evidence": f"redirect_uri host={r_host} target={host}",
                "verification": "修改/保留该 redirect_uri 提交授权，观察是否 302 携带 code/token 到外部域",
            })
        if rp.fragment:
            findings.append({
                "id": "oauth_redirect_fragment", "severity": "medium",
                "title": "redirect_uri 含 fragment（隐式流 token 泄露面）",
                "evidence": redirect_uri[:200], "verification": "确认 response_type 是否允许 token/id_token",
            })
    if "token" in rt.split() or "id_token" in rt.split():
        findings.append({
            "id": "oauth_implicit_flow", "severity": "medium",
            "title": "使用隐式流 response_type 返回令牌",
            "evidence": f"response_type={rt}", "verification": "检查令牌是否经 URL fragment 泄露到 Referer/日志",
        })
    if is_oidc and not qs.get("nonce"):
        findings.append({
            "id": "oidc_missing_nonce", "severity": "medium",
            "title": "OIDC 授权请求缺少 nonce", "evidence": raw[:240],
            "verification": "检查 id_token 重放保护是否缺失",
        })
    if qs.get("code_challenge_method") is None and is_oidc:
        findings.append({
            "id": "oauth_missing_pkce", "severity": "info",
            "title": "授权请求未使用 PKCE（公共客户端需关注授权码注入）",
            "evidence": "code_challenge 缺失", "verification": "确认客户端类型与授权码是否可被拦截复用",
        })
    redirect_uris = qs.get("redirect_uri") or ""
    if "localhost" in redirect_uris.lower() or "127.0.0.1" in redirect_uris or redirect_uris.startswith(("javascript:", "data:")):
        findings.append({
            "id": "oauth_dangerous_redirect_scheme", "severity": "high",
            "title": "redirect_uri 指向本地/危险协议地址",
            "evidence": redirect_uris[:200], "verification": "确认是否允许任意本地回调截获授权码",
        })
    return {
        "ok": True,
        "params": {k: qs.get(k) for k in ("client_id", "response_type", "redirect_uri", "scope", "state", "nonce", "code_challenge_method") if k in qs},
        "finding_count": len(findings),
        "findings": findings,
    }


def analyze_saml_response(xml_text: str) -> dict[str, Any]:
    """结构级 SAML Response 风险检查（无签名/多断言/Signature 包裹/过期/受众缺失）。"""
    import xml.etree.ElementTree as ET

    raw = str(xml_text or "").strip()
    if not raw:
        return {"ok": False, "error": "xml_text 不能为空", "findings": []}
    findings: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return {"ok": False, "error": f"SAML XML 解析失败：{exc}", "findings": []}

    def _tag(el: Any) -> str:
        return str(getattr(el, "tag", "")).split("}")[-1]

    def _all(name: str) -> list[Any]:
        return [el for el in root.iter() if _tag(el) == name]

    assertions = _all("Assertion")
    signatures = _all("Signature")
    if not assertions:
        findings.append({
            "id": "saml_no_assertion", "severity": "info",
            "title": "未找到 Assertion 节点", "evidence": "解析结果无 Assertion",
            "verification": "确认响应结构或是否加密断言",
        })
    if len(assertions) > 1:
        findings.append({
            "id": "saml_multiple_assertions", "severity": "critical",
            "title": "SAML 响应包含多个 Assertion（潜在签名包裹/XSW）",
            "evidence": f"assertion_count={len(assertions)}", "verification": "测试能否用合法签名包裹注入第二个伪造 Assertion",
        })
    if assertions and len(signatures) == 0:
        findings.append({
            "id": "saml_unsigned", "severity": "high",
            "title": "SAML 响应无 XML 签名（确认服务端是否强制验签）",
            "evidence": "未发现 ds:Signature", "verification": "篡改 NameID/属性直接提交，观察是否被接受",
        })
    elif signatures:
        # 存在签名但不在第一个 Assertion 内的直接子节点（常见 XSW 结构）
        sig_parents = {id(el): el for el in root.iter() if any(_tag(c) == "Signature" for c in list(el))}
        wrapped = False
        for parent in sig_parents.values():
            if _tag(parent) in ("Response", "Extensions") and assertions:
                wrapped = True
                break
        if wrapped:
            findings.append({
                "id": "saml_signature_wrapping_surface", "severity": "high",
                "title": "签名位于 Response/Extensions 层，Assertion 本身可能未被签名覆盖",
                "evidence": "Signature 不在 Assertion 直接子节点内", "verification": "构造 XSW 变体验证解析器取用哪份 Assertion",
            })
    for a in assertions:
        for cond in [el for el in a.iter() if _tag(el) == "Conditions"]:
            nb = str(cond.attrib.get("NotBefore") or "")
            na = str(cond.attrib.get("NotOnOrAfter") or "")
            if na and re.match(r"^\d{4}-\d{2}-\d{2}T", na):
                try:
                    from datetime import datetime, timezone

                    exp = datetime.fromisoformat(na.replace("Z", "+00:00"))
                    if exp < datetime.now(timezone.utc):
                        findings.append({
                            "id": "saml_expired", "severity": "medium",
                            "title": "SAML Assertion 已过期（验证服务端是否校验时间窗）",
                            "evidence": f"NotOnOrAfter={na} NotBefore={nb}",
                            "verification": "重放过期断言确认服务端是否拒绝",
                        })
                except ValueError:
                    pass
    audiences = [el.text for el in root.iter() if _tag(el) == "Audience" and el.text]
    if assertions and not audiences:
        findings.append({
            "id": "saml_missing_audience", "severity": "medium",
            "title": "SAML Assertion 缺少 Audience 限制",
            "evidence": "未找到 Audience", "verification": "尝试将该断言用于其他依赖方是否被接受",
        })
    return {
        "ok": True, "assertion_count": len(assertions), "signature_count": len(signatures),
        "audiences": audiences[:5], "finding_count": len(findings), "findings": findings,
    }


def analyze_reset_token(token_or_url: str) -> dict[str, Any]:
    """密码重置/邀请 token 强度与参数风险检查。"""
    raw = str(token_or_url or "").strip()
    if not raw:
        return {"ok": False, "error": "token_or_url 不能为空", "findings": []}
    findings: list[dict[str, Any]] = []
    token = raw
    query: dict[str, str] = {}
    if "://" in raw or raw.startswith("/"):
        p = urlparse(raw)
        query = {k.lower(): v[-1] for k, v in parse_qs(p.query, keep_blank_values=True).items()}
        token = next((v for k, v in query.items() if any(t in k for t in ("token", "code", "key", "sig", "reset"))), "")
    if not token:
        findings.append({
            "id": "reset_token_missing", "severity": "info",
            "title": "链接中未发现 token/code 参数", "evidence": raw[:200],
            "verification": "确认重置流程 token 位置（路径/Header/Cookie）",
        })
    else:
        if len(token) < 16:
            findings.append({
                "id": "reset_token_short", "severity": "high",
                "title": "重置 token 过短（可预测/爆破风险）",
                "evidence": f"len={len(token)}", "verification": "在限速范围内测试相邻值/低熵模式是否可枚举",
            })
        if _NUM_TOKEN_RE.match(token):
            findings.append({
                "id": "reset_token_numeric", "severity": "high",
                "title": "重置 token 为纯数字",
                "evidence": f"len={len(token)}", "verification": "验证是否存在可枚举/固定长度数字 token",
            })
        elif _HEX_TOKEN_RE.match(token) and len(token) <= 12:
            findings.append({
                "id": "reset_token_low_entropy", "severity": "high",
                "title": "重置 token 为短十六进制",
                "evidence": f"len={len(token)}", "verification": "检查是否时间戳/自增 ID 相关，验证邻近 token 是否有效",
            })
        if re.search(r"(?i)(user|uid|email|account|id)=", raw):
            findings.append({
                "id": "reset_url_user_param", "severity": "medium",
                "title": "重置链接同时携带用户标识参数（检查 token 与用户绑定）",
                "evidence": raw[:220], "verification": "替换用户参数观察 token 是否仍有效（跨用户重置）",
            })
    if query.get("redirect") or query.get("next") or query.get("return"):
        findings.append({
            "id": "reset_open_redirect_param", "severity": "medium",
            "title": "重置链接携带跳转参数（检查开放重定向/Token 泄露）",
            "evidence": str({k: query.get(k) for k in ("redirect", "next", "return") if query.get(k)})[:200],
            "verification": "修改跳转参数为外部域名，观察是否 302 并携带 token",
        })
    return {"ok": True, "token_length": len(token), "finding_count": len(findings), "findings": findings}


def analyze_session_cookies(cookie_headers: str | list[str]) -> dict[str, Any]:
    """会话 Cookie 安全属性检查（HttpOnly/Secure/SameSite/过期/命名）。"""
    raw_items = cookie_headers if isinstance(cookie_headers, list) else [str(cookie_headers or "")]
    findings: list[dict[str, Any]] = []
    cookies: list[dict[str, Any]] = []
    for raw in raw_items:
        for part in re.split(r"\r?\n", str(raw or "")):
            line = re.sub(r"(?i)^set-cookie:\s*", "", part.strip())
            if "=" not in line:
                continue
            first, *attrs = [x.strip() for x in line.split(";") if x.strip()]
            name = first.split("=", 1)[0].strip()
            attr_map = {a.split("=", 1)[0].strip().lower(): (a.split("=", 1)[1].strip() if "=" in a else True) for a in attrs}
            if not re.search(r"(?i)session|sessid|token|auth|jwt|sid|castgc", name):
                continue
            issues: list[str] = []
            if "httponly" not in attr_map:
                issues.append("missing_httponly")
            if "secure" not in attr_map:
                issues.append("missing_secure")
            if "samesite" not in attr_map:
                issues.append("missing_samesite")
            cookies.append({"name": name, "attributes": sorted(attr_map.keys()), "issues": issues})
            for issue in issues:
                if issue == "missing_httponly" and not any(f["id"] == "cookie_missing_httponly" for f in findings):
                    findings.append({
                        "id": "cookie_missing_httponly", "severity": "medium",
                        "title": "会话 Cookie 缺少 HttpOnly", "evidence": f"{name} 未设置 HttpOnly",
                        "verification": "结合 XSS 或 JS 读取验证会话窃取面",
                    })
                if issue == "missing_secure" and not any(f["id"] == "cookie_missing_secure" for f in findings):
                    findings.append({
                        "id": "cookie_missing_secure", "severity": "medium",
                        "title": "会话 Cookie 缺少 Secure 标志", "evidence": f"{name} 未设置 Secure",
                        "verification": "确认 HTTP 明文入口是否可携带该 Cookie",
                    })
                if issue == "missing_samesite" and not any(f["id"] == "cookie_missing_samesite" for f in findings):
                    findings.append({
                        "id": "cookie_missing_samesite", "severity": "low",
                        "title": "会话 Cookie 缺少 SameSite", "evidence": f"{name} 未设置 SameSite",
                        "verification": "评估跨站请求是否自动携带（CSRF 风险）",
                    })
    return {"ok": True, "cookies": cookies, "finding_count": len(findings), "findings": findings}


def auto_auth_specialist(
    *,
    jwt_token: str = "",
    oauth_url: str = "",
    target_host: str = "",
    saml_xml: str = "",
    reset_url: str = "",
    set_cookie: str = "",
) -> dict[str, Any]:
    """自动按输入组合运行认证专项检查，返回统一 findings 列表与下一步建议。"""
    findings: list[dict[str, Any]] = []
    sections: dict[str, Any] = {}
    if jwt_token:
        r = inspect_jwt(jwt_token)
        sections["jwt"] = {k: r.get(k) for k in ("ok", "alg", "claims", "expired", "has_signature", "error")}
        findings.extend(r.get("findings") or [])
    if oauth_url:
        r = analyze_oauth_request(oauth_url, target_host=target_host)
        sections["oauth"] = {"ok": r.get("ok"), "params": r.get("params"), "error": r.get("error")}
        findings.extend(r.get("findings") or [])
    if saml_xml:
        r = analyze_saml_response(saml_xml)
        sections["saml"] = {k: r.get(k) for k in ("ok", "assertion_count", "signature_count", "audiences", "error")}
        findings.extend(r.get("findings") or [])
    if reset_url:
        r = analyze_reset_token(reset_url)
        sections["reset"] = {"ok": r.get("ok"), "token_length": r.get("token_length"), "error": r.get("error")}
        findings.extend(r.get("findings") or [])
    if set_cookie:
        r = analyze_session_cookies(set_cookie)
        sections["cookies"] = {"ok": r.get("ok"), "cookies": r.get("cookies")}
        findings.extend(r.get("findings") or [])
    if not sections:
        return {"ok": False, "error": "至少提供 jwt_token/oauth_url/saml_xml/reset_url/set_cookie 之一", "findings": []}
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings.sort(key=lambda f: sev_rank.get(str(f.get("severity") or ""), 0), reverse=True)
    return {
        "ok": True,
        "sections": sections,
        "finding_count": len(findings),
        "findings": findings,
        "guidance": (
            "以上为静态/结构级线索，提交前必须用真实请求复核并补齐最小证据（响应片段/状态变化），禁止仅凭配置缺失直接报洞"
            if findings else "未发现明显认证配置风险；可结合实际流量继续人工/智能体验证"
        ),
    }
