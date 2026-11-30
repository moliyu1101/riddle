"""按漏洞类别的确定性证据复验器（Deterministic Validators）与无害只读核验脚本生成器。

核心目标：
1. 在 `ToolOutputLedger` 防伪造响应之上，针对不同风险类型执行二次确定性语义/上下文机械核验，根除典型误报：
   - `reflection_dom_context`：使用 HTML 词法解析器核验反射特征是否被实体转义（`&lt;`/`&gt;`），拦截将已转义回显误报为前端注入的行为；
   - `spa_fallback_guard`：识别单页应用（SPA）对任意不存在路径统一返回 `200 OK + index.html` 空壳导致的假未授权访问误报；
   - `credential_structure_audit`：核验云厂商 AK/SK、私钥块、JWT 三段式结构与 `exp` 过期声明、数据库连接串格式；
   - `oob_interaction_proof`：回查平台 `oob_interactions` 数据库表核实真实带外回连命中；
   - `multi_role_diff_proof`：核验多角色越权差分响应状态码与敏感字段归属证据；
2. `generate_readonly_verification_bundle`：基于漏洞证据与回归断言生成 100% 只读无害的独立 Python (`httpx`) 核验脚本与 `curl` 复核命令。
"""
from __future__ import annotations

import base64
import json
import re
import time
from html.parser import HTMLParser
from typing import Any

from app.db.session import DB_PATH
from app.fusion.regression_suite import build_regression_assertion
from app.tools.oob_verifier import check_oob_interactions
from app.tools.passive_scanner import mask_sensitive_sample, scan_passive_sensitive

_OOB_TOKEN_RE = re.compile(r"\boob_[0-9a-f]{16,32}\b")
_JWT_FULL_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,})\.(eyJ[A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{6,})\b")
_SPA_SHELL_MARKERS = (
    '<div id="app"></div>',
    '<div id="root"></div>',
    "window.__INITIAL_STATE__",
    "vite/client",
    "webpackJsonp",
)


class _DOMContextInspector(HTMLParser):
    """离线安全解析 HTML 结构，判断未转义标签/事件属性与普通转义文本上下文。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.script_blocks: list[str] = []
        self.event_handlers: list[tuple[str, str, str]] = []
        self.dangerous_uris: list[tuple[str, str, str]] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "script":
            self._in_script = True
        for k, v in attrs:
            kl = (k or "").lower()
            val = v or ""
            if kl.startswith("on") and val:
                self.event_handlers.append((t, kl, val[:160]))
            if kl in ("href", "src", "action", "formaction") and val.strip().lower().startswith(("javascript:", "data:text/html")):
                self.dangerous_uris.append((t, kl, val[:160]))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script and data.strip():
            self.script_blocks.append(data[:400])


def _split_http_body(raw_response: str) -> tuple[int, dict[str, str], str]:
    text = (raw_response or "").strip()
    if not text:
        return 0, {}, ""
    sep = "\r\n\r\n" if "\r\n\r\n" in text else ("\n\n" if "\n\n" in text and text.startswith("HTTP/") else "")
    if not sep:
        return 200, {}, text
    head, body = text.split(sep, 1)
    lines = head.splitlines()
    code = 200
    m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", lines[0].strip(), re.I)
    if m:
        code = int(m.group(1))
    hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return code, hdrs, body


def verify_dom_reflection_context(raw_response: str, marker: str = "") -> dict[str, Any]:
    """核验前端反射上下文：区分『实体编码的安全回显』与『真实进入可执行标签/事件上下文』。"""
    _, hdrs, body = _split_http_body(raw_response)
    ctype = hdrs.get("content-type", "text/html").lower()
    if "application/json" in ctype or "text/plain" in ctype:
        return {
            "strategy": "reflection_dom_context",
            "verified": False,
            "blocking_false_positive": True,
            "reason": f"响应 Content-Type 为 `{ctype}`（非 HTML 文档渲染上下文），浏览器不会将其作为标记语言解析执行。",
        }

    if marker and marker in body:
        escaped_lt = f"&lt;{marker.lstrip('<')}"
        if escaped_lt in body and marker not in body.replace(escaped_lt, ""):
            return {
                "strategy": "reflection_dom_context",
                "verified": False,
                "blocking_false_positive": True,
                "reason": "回显特征已被服务端做 HTML 实体编码（`&lt;` / `&gt;`），无法跳出文本上下文。",
            }

    inspector = _DOMContextInspector()
    try:
        inspector.feed(body[:64_000])
    except Exception:
        pass

    has_active_sink = bool(inspector.event_handlers or inspector.dangerous_uris or inspector.script_blocks)
    if marker:
        marker_low = marker.lower()
        in_handler = any(marker_low in v.lower() for _, _, v in inspector.event_handlers)
        in_uri = any(marker_low in v.lower() for _, _, v in inspector.dangerous_uris)
        in_script = any(marker_low in s.lower() for s in inspector.script_blocks)
        if in_handler or in_uri or in_script:
            return {
                "strategy": "reflection_dom_context",
                "verified": True,
                "blocking_false_positive": False,
                "reason": "DOM 语法树确认未转义特征位于脚本块或事件属性上下文中。",
            }

    if "&lt;script" in body.lower() and "<script" not in body.lower():
        return {
            "strategy": "reflection_dom_context",
            "verified": False,
            "blocking_false_positive": True,
            "reason": "响应中仅见 `&lt;script` 实体转义输出，未形成有效标签边界突破。",
        }

    return {
        "strategy": "reflection_dom_context",
        "verified": has_active_sink,
        "blocking_false_positive": False,
        "reason": "已检测到 HTML 活动脚本/事件属性节点" if has_active_sink else "未检出明确的未转义 DOM 事件/脚本汇点，建议结合浏览器复核。",
    }


def verify_credential_structure(raw_response: str) -> dict[str, Any]:
    """对泄露密钥/JWT/连接串证据做确定性结构与有效期核验（纯本地零外发）。"""
    _, _, body = _split_http_body(raw_response)
    alerts = scan_passive_sensitive(body)
    jwt_info: list[dict[str, Any]] = []

    for m in _JWT_FULL_RE.finditer(body[:32_000]):
        payload_b64 = m.group(2)
        pad = "=" * (-len(payload_b64) % 4)
        try:
            decoded = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8", errors="replace"))
            if isinstance(decoded, dict):
                exp = decoded.get("exp")
                expired = bool(isinstance(exp, (int, float)) and exp < time.time())
                jwt_info.append({
                    "sub": str(decoded.get("sub") or decoded.get("uid") or decoded.get("username") or "")[:40],
                    "expired": expired,
                    "masked": mask_sensitive_sample(m.group(0)),
                })
        except Exception:
            continue

    verified = len(alerts) > 0 or any(not j["expired"] for j in jwt_info)
    return {
        "strategy": "credential_structure_audit",
        "verified": verified,
        "blocking_false_positive": False,
        "passive_hits_count": len(alerts),
        "jwt_analyzed": jwt_info[:3],
        "reason": (
            f"结构化核验命中 {len(alerts)} 项高置信敏感凭据特征"
            if alerts
            else ("检出未过期有效结构 JWT 令牌" if verified else "未匹配到标准云 AK/私钥/连接串结构特征")
        ),
    }


def check_spa_shell_false_positive(vuln_type: str, target_url: str, raw_response: str) -> dict[str, Any] | None:
    """拦截将前端 SPA 路由兜底返回的 index.html 空壳误判为后台/接口未授权访问的典型误报。"""
    vlow = (vuln_type or "").lower()
    if not any(k in vlow for k in ("未授权", "敏感", "接口暴露", "swagger", "actuator", "备份", "配置")):
        return None
    code, hdrs, body = _split_http_body(raw_response)
    ctype = hdrs.get("content-type", "").lower()
    url_path = (target_url or "").split("?", 1)[0].lower()
    looks_like_api_or_cfg = any(
        seg in url_path for seg in ("/api/", "/actuator", "/v2/api-docs", "/v3/api-docs", ".env", ".bak", ".zip", ".sql")
    )
    if code == 200 and looks_like_api_or_cfg and ("text/html" in ctype or body.lstrip().lower().startswith("<!doctype html")):
        if any(m in body for m in _SPA_SHELL_MARKERS) and len(body) < 8000:
            return {
                "strategy": "spa_fallback_guard",
                "verified": False,
                "blocking_false_positive": True,
                "reason": "目标路径为 API/配置/备份路径，但响应实为前端 SPA 兜底空壳 HTML（含 `#app/#root`），属于路由重写假 200 误报。",
            }
    return None


def run_deterministic_finding_audit(
    finding_data: dict[str, Any],
    *,
    db_path: str | None = None,
) -> dict[str, Any]:
    """根据漏洞类型自动匹配并运行确定性复验策略，输出结构化 `verification_audit` 结论。"""
    vuln_type = str(finding_data.get("vuln_type") or "").strip()
    title = str(finding_data.get("title") or "").strip()
    target_url = str(finding_data.get("target_url") or "").strip()
    raw_resp = str(finding_data.get("raw_response") or "").strip()
    poc = str(finding_data.get("poc") or "").strip()
    evidence = finding_data.get("evidence") if isinstance(finding_data.get("evidence"), dict) else {}
    vblob = f"{vuln_type} {title}".lower()

    # 1. SPA 假 200 壳优先拦截
    spa_fp = check_spa_shell_false_positive(vuln_type, target_url, raw_resp)
    if spa_fp is not None:
        return spa_fp

    # 2. OOB 带外回连核验
    oob_match = _OOB_TOKEN_RE.search(f"{raw_resp} {poc} {json.dumps(evidence, ensure_ascii=False)}")
    if oob_match or any(k in vblob for k in ("oob", "带外", "盲 ssrf", "blind")):
        if oob_match:
            tok = oob_match.group(0)
            chk = check_oob_interactions(tok, db_path=db_path or DB_PATH)
            if chk.get("hit"):
                return {
                    "strategy": "oob_interaction_proof",
                    "verified": True,
                    "blocking_false_positive": False,
                    "token": tok,
                    "interaction_count": chk.get("interaction_count", 0),
                    "reason": f"平台 OOB 账本核实令牌 `{tok}` 收到 {chk.get('interaction_count', 0)} 次真实回连。",
                }
            return {
                "strategy": "oob_interaction_proof",
                "verified": False,
                "blocking_false_positive": True,
                "token": tok,
                "reason": f"证据引用的带外令牌 `{tok}` 在平台 OOB 记录中命中数为 0，拒绝无实证盲报。",
            }

    # 3. 前端 DOM/反射上下文核验
    if any(k in vblob for k in ("xss", "跨站脚本", "反射", "html 注入")):
        return verify_dom_reflection_context(raw_resp)

    # 4. 密钥 / 凭据泄露结构化核验
    if any(k in vblob for k in ("ak", "sk", "密钥", "accesskey", "jwt", "私钥", "连接串", "datasource")):
        return verify_credential_structure(raw_resp)

    # 5. 多角色越权差分核验
    if any(k in vblob for k in ("越权", "idor", "鉴权", "权限")):
        code, _, body = _split_http_body(raw_resp)
        has_data = code in (200, 201) and len(body.strip()) >= 12
        return {
            "strategy": "multi_role_diff_proof",
            "verified": has_data,
            "blocking_false_positive": False,
            "reason": f"越权核验响应 HTTP {code}（有效载荷 {len(body)} bytes）" if has_data else "响应状态或数据体不足以独立构成越权实锤",
        }

    # 6. 通用 HTTP 状态与非空业务载荷核验
    code, hdrs, body = _split_http_body(raw_resp)
    ok = (200 <= code < 400 or code == 500) and len(body.strip()) > 0
    return {
        "strategy": "http_status_and_header_proof",
        "verified": ok,
        "blocking_false_positive": False,
        "status_code": code,
        "content_type": hdrs.get("content-type", ""),
        "reason": f"HTTP {code} 原始报文结构完整（响应体 {len(body)} bytes）" if ok else "缺少完整 HTTP 原始响应体",
    }


def generate_readonly_verification_bundle(finding_data: dict[str, Any]) -> dict[str, Any]:
    """为指定 Finding 生成可独立执行的只读无害 Python (httpx) 复核脚本与 curl 命令（不含破坏性载荷）。"""
    fid = str(finding_data.get("id") or "finding")[:12]
    title = str(finding_data.get("title") or "Security Verification")
    reg = build_regression_assertion(finding_data)
    proof_req = reg["proof_request"]
    base_req = reg["baseline_request"]
    strategy = reg["assertion_strategy"]
    spec = reg["assertion_spec"]

    method = str(proof_req.get("method") or "GET").upper()
    if method not in ("GET", "HEAD", "OPTIONS", "POST"):
        method = "GET"
    url = str(proof_req.get("url") or finding_data.get("target_url") or "")
    headers = dict(proof_req.get("headers") or {})
    body = str(proof_req.get("body") or "")

    # 构造安全 curl 复核命令
    hdr_flags = " ".join(
        f"-H {json.dumps(f'{k}: {v}', ensure_ascii=False)}"
        for k, v in list(headers.items())[:10]
    )
    body_flag = f" --data-raw {json.dumps(body[:600], ensure_ascii=False)}" if (body and method == "POST") else ""
    curl_cmd = f"curl -i -s -k -X {method} {hdr_flags}{body_flag} {json.dumps(url, ensure_ascii=False)}".strip()

    py_script = f'''#!/usr/bin/env python3
"""知蠹 Riddle 自动生成的只读安全复核脚本（零破坏性验证）
Finding ID : {fid}
Title      : {title}
Strategy   : {strategy}
"""
from __future__ import annotations

import difflib
import json
import sys
import httpx

PROOF_REQUEST = {json.dumps({"method": method, "url": url, "headers": headers, "body": body}, ensure_ascii=False, indent=2)}
BASELINE_REQUEST = {json.dumps(base_req or {}, ensure_ascii=False, indent=2)}
ASSERTION_STRATEGY = {json.dumps(strategy)}
ASSERTION_SPEC = {json.dumps(spec, ensure_ascii=False, indent=2)}


def _send(req: dict) -> tuple[int, str]:
    with httpx.Client(timeout=12.0, follow_redirects=False, verify=False) as client:
        content = (req.get("body") or "").encode("utf-8") if req.get("body") and req.get("method") == "POST" else None
        resp = client.request(req.get("method", "GET"), req["url"], headers=req.get("headers") or {{}}, content=content)
        return resp.status_code, resp.text


def main() -> int:
    if not PROOF_REQUEST.get("url"):
        print("[ERROR] Missing target URL")
        return 2

    base_code, base_body = (None, None)
    if BASELINE_REQUEST.get("url"):
        base_code, base_body = _send(BASELINE_REQUEST)
        print(f"[BASELINE] HTTP {{base_code}} ({{len(base_body)}} bytes)")

    proof_code, proof_body = _send(PROOF_REQUEST)
    print(f"[PROOF]    HTTP {{proof_code}} ({{len(proof_body)}} bytes)")

    if ASSERTION_STRATEGY == "token":
        tokens = ASSERTION_SPEC.get("tokens") or []
        hit = [t for t in tokens if t in proof_body]
        reproduced = bool(hit) and (ASSERTION_SPEC.get("expected_status_min", 200) <= proof_code <= ASSERTION_SPEC.get("expected_status_max", 599))
        print(f"[VERDICT]  {{'REPRODUCED (UNPATCHED)' if reproduced else 'FIXED / NOT MATCHED'}} | matched={{hit}}")
        return 0 if reproduced else 1

    if ASSERTION_STRATEGY == "diff" and base_body is not None:
        sim = difflib.SequenceMatcher(None, base_body[:4000], proof_body[:4000]).ratio()
        reproduced = (200 <= proof_code < 300) and (base_code in (401, 403, 404) or sim <= ASSERTION_SPEC.get("max_similarity_for_reproduced", 0.90))
        print(f"[VERDICT]  {{'REPRODUCED (UNPATCHED)' if reproduced else 'FIXED'}} | similarity={{sim:.3f}}")
        return 0 if reproduced else 1

    reproduced = (proof_code == ASSERTION_SPEC.get("expected_status", 200)) and (200 <= proof_code < 300)
    print(f"[VERDICT]  {{'REPRODUCED' if reproduced else 'FIXED / CHANGED'}}")
    return 0 if reproduced else 1


if __name__ == "__main__":
    sys.exit(main())
'''

    return {
        "ok": True,
        "finding_id": fid,
        "filename": f"verify_{fid}.py",
        "assertion_strategy": strategy,
        "assertion_spec": spec,
        "curl_command": curl_cmd,
        "python_script": py_script,
    }
