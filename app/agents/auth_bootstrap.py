"""用户提供的登录凭据：解析类型、按目标匹配、启动必试注入/登录。

不提供凭据时整条链路无操作（兼容现状）。事件/状态只暴露 kinds 与字段名，不出明文。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

# ---- 解析 ----

_BEARER_RE = re.compile(r"(?i)\bBearer\s+(\S+)")
_AUTH_HEADER_RE = re.compile(r"(?i)^\s*Authorization\s*:\s*(.+)$", re.M)
_COOKIE_HEADER_RE = re.compile(r"(?i)^\s*Cookie\s*:\s*(.+)$", re.M)
_USER_PASS_LINE = re.compile(
    r"(?i)(?:用户名|账号|帐号|账户|username|user)\s*[:=：]\s*(\S+).{0,40}?"
    r"(?:密码|password|passwd|pwd)\s*[:=：]\s*(\S+)"
)
_SLASH_PAIR = re.compile(r"(?i)^\s*([^\s/]{1,64})\s*/\s*([^\s]{1,128})\s*$")
_KV_COOKIE = re.compile(r"^[A-Za-z0-9_.\-]+=\S+")


def _strip(s: Any) -> str:
    return str(s or "").strip()


def parse_cookie_string(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    text = _strip(raw)
    if not text:
        return out
    text = re.sub(r"(?i)^Cookie\s*:\s*", "", text).strip()
    for part in text.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        k, v = k.strip(), v.strip()
        if k:
            out[k] = v
    return out


def normalize_binding(raw: dict | None) -> dict[str, Any]:
    """把一条用户 binding 规范化，并标出 kinds。"""
    src = dict(raw or {})
    target = _strip(src.get("target")) or "*"
    username = _strip(src.get("username"))
    password = _strip(src.get("password"))
    cookie = _strip(src.get("cookie"))
    authorization = _strip(src.get("authorization") or src.get("Authorization"))
    login_url = _strip(src.get("login_url"))
    totp_secret = _strip(src.get("totp_secret") or src.get("totp"))
    username_field = _strip(src.get("username_field")) or "username"
    password_field = _strip(src.get("password_field")) or "password"
    totp_field = _strip(src.get("totp_field")) or "totp"
    note = _strip(src.get("note"))
    blob = _strip(src.get("raw"))

    cookies: dict[str, str] = {}
    headers: dict[str, str] = {}

    if blob:
        m = _AUTH_HEADER_RE.search(blob)
        if m and not authorization:
            authorization = m.group(1).strip()
        m = _COOKIE_HEADER_RE.search(blob)
        if m and not cookie:
            cookie = m.group(1).strip()
        m = _BEARER_RE.search(blob)
        if m and not authorization:
            authorization = f"Bearer {m.group(1)}"
        if not totp_secret:
            m = re.search(r"(?im)^\s*(?:totp(?:_secret)?|otp_secret)\s*[:=]\s*([A-Z2-7][A-Z2-7=\s-]{10,64})\s*$", blob)
            if m:
                totp_secret = m.group(1).strip()
        m = _USER_PASS_LINE.search(blob)
        if m and not (username and password):
            username, password = m.group(1), m.group(2)
        if not (username and password):
            m = _SLASH_PAIR.match(blob.splitlines()[0] if blob else "")
            if m and "/" in blob.splitlines()[0] and "Cookie" not in blob[:40]:
                # 仅当整行像 user/pass 且不像 cookie 串
                line0 = blob.splitlines()[0].strip()
                if "=" not in line0 and _SLASH_PAIR.match(line0):
                    username, password = m.group(1), m.group(2)
        if not cookie and _KV_COOKIE.match(blob.split(";")[0].strip()):
            cookie = blob

    if cookie:
        cookies.update(parse_cookie_string(cookie))
    if authorization:
        if not re.match(r"(?i)^Bearer\s+", authorization) and not re.match(r"(?i)^\w+\s+", authorization):
            authorization = f"Bearer {authorization}"
        headers["Authorization"] = authorization

    kinds: list[str] = []
    if cookies:
        kinds.append("cookie")
    if headers.get("Authorization"):
        kinds.append("bearer")
    if username and password:
        kinds.append("password")
    if totp_secret:
        kinds.append("totp")

    return {
        "target": target,
        "username": username,
        "password": password,
        "cookie": cookie,
        "authorization": authorization,
        "login_url": login_url,
        "totp_secret": totp_secret,
        "username_field": username_field,
        "password_field": password_field,
        "totp_field": totp_field,
        "note": note,
        "cookies": cookies,
        "headers": headers,
        "kinds": kinds,
    }


def normalize_bindings(raw_list: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_list, list):
        return []
    out = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        nb = normalize_binding(item)
        if nb["kinds"]:
            out.append(nb)
    return out


def has_any_bindings(raw_list: Any) -> bool:
    return bool(normalize_bindings(raw_list))


# ---- 智能多格式解析（原始 HTTP 请求 / cURL / fetch / 自然语言 / 批量行） ----

_COMMENT_PREFIXES = ("#", "//", ";")
_HTTP_METHOD_LINE = re.compile(r"^\s*(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+\S+", re.I)
_HTTP_FULL_START = re.compile(r"^\s*(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$", re.I)
_AT_CRED = re.compile(r"^\s*(?:https?://)?([^:/@\s]+):([^@\s]+)@(\S+)\s*$")
_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})\b")
_URL_RE = re.compile(r"(https?://[^\s'\"<>\\,;)；，]+)")
_CURL_START_RE = re.compile(r"(?i)^\s*curl(?:\.exe)?\s+")
_FETCH_START_RE = re.compile(r"(?i)^\s*(?:await\s+)?fetch\s*\(")
_CUSTOM_AUTH_HEADER_NAMES = frozenset({
    "authorization",
    "x-token",
    "x-auth-token",
    "x-access-token",
    "access-token",
    "x-api-key",
    "api-key",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "token",
    "satoken",
    "jwt",
    "session-id",
    "x-user-token",
    "x-app-token",
})
_USER_KEYS = ("username", "user", "account", "login", "loginname", "phone", "mobile", "email", "uid", "userName")
_PASS_KEYS = ("password", "passwd", "pwd", "pass", "secret")
_NL_ACCOUNT_RE = re.compile(
    r"(?i)(?:用户名|账号|帐号|账户|登录名|手机号|邮箱|username|user|account)\s*(?:是|为|:|=|：|\s)\s*([A-Za-z0-9_.\-@+]+)"
)
_NL_PASS_RE = re.compile(
    r"(?i)(?:密码|口令|password|passwd|pwd)\s*(?:是|为|:|=|：|\s)\s*([^\s,，;；。\"']+)"
)
_NL_COOKIE_RE = re.compile(
    r"(?i)(?:cookie|cookies|会话)\s*(?:是|为|:|=|：|\s)\s*([^\r\n。；]+)"
)
_NL_TOKEN_RE = re.compile(
    r"(?i)(?:token|bearer|jwt|access_token|satoken|鉴权头|授权头)\s*(?:是|为|:|=|：|\s)\s*(?:Bearer\s+)?([A-Za-z0-9_\-.=:+/]{10,})"
)


def _mask_secret(val: str) -> str:
    s = _strip(val)
    if not s:
        return ""
    if len(s) <= 6:
        return "******"
    return f"{s[:3]}***{s[-3:]}"


def _infer_role_name(hint_text: str, idx: int) -> str:
    low = (hint_text or "").lower()
    if any(k in low for k in ("超管", "管理员", "admin", "root", "superadmin", "manager")):
        return "admin"
    if any(k in low for k in ("用户b", "账号b", "b账号", "user_b", "userb", "普通用户b", "租户b", "tenant_b", "account_b")):
        return "user_b"
    if any(k in low for k in ("用户a", "账号a", "a账号", "user_a", "usera", "普通用户a", "普通用户", "租户a", "tenant_a", "account_a")):
        return "user_a"
    if any(k in low for k in ("测试号", "访客", "guest", "viewer")):
        return "guest"
    if idx == 1:
        return "user_a"
    if idx == 2:
        return "user_b"
    return f"account_{idx}"


def _infer_auth_kind(binding: dict[str, Any]) -> str:
    kinds = binding.get("kinds") or []
    if "cookie" in kinds:
        return "cookie"
    if "bearer" in kinds or binding.get("headers"):
        return "bearer"
    if "password" in kinds:
        return "json"
    return "cookie"


def _build_masked_preview(binding: dict[str, Any]) -> str:
    parts: list[str] = []
    if binding.get("username"):
        parts.append(f"账号:{binding['username']}")
    if binding.get("password"):
        parts.append(f"密码:{_mask_secret(binding['password'])}")
    if binding.get("cookie"):
        ck_names = list((binding.get("cookies") or {}).keys())[:4]
        parts.append(f"Cookie({','.join(ck_names) or 'raw'})")
    hdrs = binding.get("headers") or {}
    for hk, hv in list(hdrs.items())[:3]:
        parts.append(f"{hk}:{_mask_secret(str(hv))}")
    return " · ".join(parts) or "凭据"


def _enrich_binding(nb: dict[str, Any], *, source_format: str = "batch_line", hint_text: str = "", idx: int = 1, extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
    hdrs = dict(nb.get("headers") or {})
    if extra_headers:
        for k, v in extra_headers.items():
            if k and v:
                hdrs[k] = v
    nb["headers"] = hdrs
    if hdrs and "bearer" not in nb["kinds"] and any(k.lower() != "cookie" for k in hdrs):
        nb["kinds"].append("bearer")
    nb["role_name"] = _strip(nb.get("role_name")) or _infer_role_name(hint_text or nb.get("note") or nb.get("username") or "", idx)
    nb["auth_kind"] = _infer_auth_kind(nb)
    nb["source_format"] = source_format
    nb["masked_preview"] = _build_masked_preview(nb)
    return nb


def _extract_creds_from_body(body: str) -> tuple[str, str]:
    text = _strip(body)
    if not text:
        return "", ""
    # Try JSON
    if text.startswith("{"):
        try:
            import json as _json

            obj = _json.loads(text)
            if isinstance(obj, dict):
                low_map = {str(k).lower(): str(v) for k, v in obj.items() if v is not None}
                u = next((low_map[k.lower()] for k in _USER_KEYS if k.lower() in low_map and low_map[k.lower()].strip()), "")
                p = next((low_map[k.lower()] for k in _PASS_KEYS if k.lower() in low_map and low_map[k.lower()].strip()), "")
                if u and p:
                    return u.strip(), p.strip()
        except Exception:
            pass
    # Try form urlencoded
    if "=" in text and ("&" in text or any(k in text.lower() for k in _PASS_KEYS)):
        from urllib.parse import parse_qs

        try:
            qs = parse_qs(text, keep_blank_values=False)
            low_qs = {k.lower(): v[0] for k, v in qs.items() if v}
            u = next((low_qs[k.lower()] for k in _USER_KEYS if k.lower() in low_qs), "")
            p = next((low_qs[k.lower()] for k in _PASS_KEYS if k.lower() in low_qs), "")
            if u and p:
                return u.strip(), p.strip()
        except Exception:
            pass
    return "", ""


def _parse_http_request_block(block: str, idx: int) -> Optional[dict[str, Any]]:
    lines = [ln.rstrip("\r") for ln in block.splitlines()]
    if not lines:
        return None
    m_start = _HTTP_FULL_START.match(lines[0].strip())
    if not m_start:
        return None
    method, req_path = m_start.group(1).upper(), m_start.group(2).strip()
    headers: dict[str, str] = {}
    body_start = len(lines)
    for i, ln in enumerate(lines[1:], 1):
        if not ln.strip():
            body_start = i + 1
            break
        if ":" not in ln:
            # No colon header line — not a real raw HTTP header block
            if i == 1:
                return None
            continue
        k, _, v = ln.partition(":")
        k, v = k.strip(), v.strip()
        if k:
            headers[k] = v

    host = ""
    cookie = ""
    authorization = ""
    custom_auth_headers: dict[str, str] = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl == "host":
            host = v
        elif kl == "cookie":
            cookie = v
        elif kl == "authorization":
            authorization = v
        elif kl in _CUSTOM_AUTH_HEADER_NAMES:
            custom_auth_headers[k] = v

    body = "\n".join(lines[body_start:]).strip()
    username, password = _extract_creds_from_body(body)
    if not (cookie or authorization or custom_auth_headers or (username and password)):
        return None

    target = host or "*"
    login_url = ""
    if username and password and host:
        scheme = "https" if ":443" in host or host.endswith(":443") else "https"
        if req_path.startswith("http"):
            login_url = req_path
        else:
            login_url = f"{scheme}://{host}{req_path if req_path.startswith('/') else '/' + req_path}"
    nb = normalize_binding({
        "target": target,
        "cookie": cookie,
        "authorization": authorization,
        "username": username,
        "password": password,
        "login_url": login_url,
        "note": f"从 {method} {req_path} 抓包自动提取",
    })
    if custom_auth_headers:
        nb["headers"].update(custom_auth_headers)
        if "bearer" not in nb["kinds"]:
            nb["kinds"].append("bearer")
    if not nb["kinds"]:
        return None
    return _enrich_binding(nb, source_format="http_request", hint_text=f"{target} {username}", idx=idx, extra_headers=custom_auth_headers)


def _parse_curl_block(block: str, idx: int) -> Optional[dict[str, Any]]:
    # Join bash \ and cmd ^ line continuations
    cleaned = re.sub(r"[\\^]\s*\r?\n\s*", " ", block.strip())
    # Strip cmd ^ escaping on special chars when ^" is seen
    cleaned = cleaned.replace('^"', '"').replace("^'", "'").replace("^&", "&").replace("^%", "%")
    m_url = _URL_RE.search(cleaned)
    target_url = m_url.group(1) if m_url else ""
    host = _host_of(target_url) if target_url else "*"

    cookie = ""
    authorization = ""
    custom_auth_headers: dict[str, str] = {}
    username = ""
    password = ""

    # -H / --header "..." or '...'
    for m_h in re.finditer(r"""(?i)(?:-H|--header)\s+(?:"([^"]+)"|'([^']+)')""", cleaned):
        hdr = (m_h.group(1) or m_h.group(2) or "").strip()
        if ":" not in hdr:
            continue
        k, _, v = hdr.partition(":")
        k, v = k.strip(), v.strip()
        kl = k.lower()
        if kl == "cookie":
            cookie = v
        elif kl == "authorization":
            authorization = v
        elif kl in _CUSTOM_AUTH_HEADER_NAMES:
            custom_auth_headers[k] = v

    # -b / --cookie
    if not cookie:
        m_b = re.search(r"""(?i)(?:-b|--cookie)\s+(?:"([^"]+)"|'([^']+)'|(\S+))""", cleaned)
        if m_b:
            cookie = (m_b.group(1) or m_b.group(2) or m_b.group(3) or "").strip()

    # -u / --user user:pass
    m_u = re.search(r"""(?i)(?:-u|--user)\s+(?:"([^"]+)"|'([^']+)'|(\S+))""", cleaned)
    if m_u:
        raw_u = (m_u.group(1) or m_u.group(2) or m_u.group(3) or "").strip()
        if ":" in raw_u:
            username, _, password = raw_u.partition(":")

    # -d / --data / --data-raw / --data-binary
    if not (username and password):
        for m_d in re.finditer(r"""(?i)(?:-d|--data(?:-raw|-binary|-urlencode)?)\s+(?:\$'([^']*)'|'([^']*)'|"((?:\\.|[^"\\])*)")""", cleaned):
            body = (m_d.group(1) or m_d.group(2) or m_d.group(3) or "").replace('\\"', '"').replace("\\'", "'")
            u, p = _extract_creds_from_body(body)
            if u and p:
                username, password = u, p
                break

    if not (cookie or authorization or custom_auth_headers or (username and password)):
        return None
    nb = normalize_binding({
        "target": host or "*",
        "cookie": cookie,
        "authorization": authorization,
        "username": username,
        "password": password,
        "login_url": target_url if (username and password) else "",
        "note": "从 cURL 命令自动提取",
    })
    if custom_auth_headers:
        nb["headers"].update(custom_auth_headers)
        if "bearer" not in nb["kinds"]:
            nb["kinds"].append("bearer")
    if not nb["kinds"]:
        return None
    return _enrich_binding(nb, source_format="curl", hint_text=f"{target_url} {username}", idx=idx, extra_headers=custom_auth_headers)


def _parse_fetch_block(block: str, idx: int) -> Optional[dict[str, Any]]:
    m_url = _URL_RE.search(block)
    target_url = m_url.group(1) if m_url else ""
    host = _host_of(target_url) if target_url else "*"

    cookie = ""
    authorization = ""
    custom_auth_headers: dict[str, str] = {}
    for m_kv in re.finditer(r"""["']([A-Za-z0-9_\-]+)["']\s*:\s*["']([^"']+)["']""", block):
        k, v = m_kv.group(1).strip(), m_kv.group(2).strip()
        kl = k.lower()
        if kl == "cookie":
            cookie = v
        elif kl == "authorization":
            authorization = v
        elif kl in _CUSTOM_AUTH_HEADER_NAMES:
            custom_auth_headers[k] = v

    username = ""
    password = ""
    m_body = re.search(r"""["']?body["']?\s*:\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')""", block)
    if m_body:
        raw_body = (m_body.group(1) or m_body.group(2) or "").replace('\\"', '"').replace("\\'", "'")
        username, password = _extract_creds_from_body(raw_body)

    if not (cookie or authorization or custom_auth_headers or (username and password)):
        return None
    nb = normalize_binding({
        "target": host or "*",
        "cookie": cookie,
        "authorization": authorization,
        "username": username,
        "password": password,
        "login_url": target_url if (username and password) else "",
        "note": "从 fetch 请求自动提取",
    })
    if custom_auth_headers:
        nb["headers"].update(custom_auth_headers)
        if "bearer" not in nb["kinds"]:
            nb["kinds"].append("bearer")
    if not nb["kinds"]:
        return None
    return _enrich_binding(nb, source_format="fetch", hint_text=f"{target_url} {username}", idx=idx, extra_headers=custom_auth_headers)


def _parse_natural_language_segment(seg: str, idx: int) -> Optional[dict[str, Any]]:
    text = seg.strip()
    if not text:
        return None
    m_url = _URL_RE.search(text)
    found_url = m_url.group(1) if m_url else ""
    host = _host_of(found_url) if found_url else "*"

    username = ""
    password = ""
    m_up = _USER_PASS_LINE.search(text)
    if m_up:
        username, password = m_up.group(1).strip(), m_up.group(2).strip()
    else:
        m_u = _NL_ACCOUNT_RE.search(text)
        m_p = _NL_PASS_RE.search(text)
        if m_u and m_p:
            username, password = m_u.group(1).strip(), m_p.group(1).strip()
        else:
            # Check inline "alice/Pass123" or "alice:Pass123" inside Chinese prose
            m_pair = re.search(r"(?<![/:A-Za-z0-9])([A-Za-z][A-Za-z0-9_.\-]{1,40})\s*[:/]\s*([^\s,，;；。/]{4,64})", text)
            if m_pair and not m_pair.group(1).lower().startswith(("http", "https")):
                cand_u, cand_p = m_pair.group(1), m_pair.group(2)
                if not (cand_p.isdigit() and "." in cand_u):
                    username, password = cand_u, cand_p

    cookie = ""
    m_ck = _COOKIE_HEADER_RE.search(text) or _NL_COOKIE_RE.search(text)
    if m_ck:
        raw_ck = m_ck.group(1).strip()
        # Trim trailing natural-language clause like "，token是..."
        raw_ck = re.split(r"[,，]\s*(?:token|bearer|jwt|authorization|登录|密码|用户)", raw_ck, maxsplit=1, flags=re.I)[0].strip()
        if "=" in raw_ck:
            cookie = raw_ck

    authorization = ""
    m_auth = _AUTH_HEADER_RE.search(text)
    if m_auth:
        authorization = m_auth.group(1).strip()
    else:
        m_jwt = _JWT_RE.search(text)
        if m_jwt:
            authorization = f"Bearer {m_jwt.group(1)}"
        else:
            m_tok = _NL_TOKEN_RE.search(text)
            if m_tok:
                tok = m_tok.group(1).strip()
                authorization = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"

    if not (cookie or authorization or (username and password)):
        return None
    nb = normalize_binding({
        "target": host or "*",
        "username": username,
        "password": password,
        "cookie": cookie,
        "authorization": authorization,
        "login_url": found_url if (username and password) else "",
        "note": text[:100],
    })
    if not nb["kinds"]:
        return None
    return _enrich_binding(nb, source_format="natural_language", hint_text=text, idx=idx)


def _split_cred_line(line: str) -> Optional[dict[str, str]]:
    """把一行结构化凭据拆成 {target, username, password}；拆不出返回 None。"""
    if _HTTP_METHOD_LINE.match(line) or " HTTP/" in line:
        return None  # 原始 HTTP 请求行，不是凭据
    m = _AT_CRED.match(line)  # user:pass@host（可带 https:// 前缀）
    if m:
        return {"target": m.group(3), "username": m.group(1), "password": m.group(2)}
    if "|" in line:  # host|user|pass 或 user|pass
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 3 and parts[1] and parts[2]:
            return {"target": parts[0], "username": parts[1], "password": parts[2]}
        if len(parts) == 2 and parts[0] and parts[1]:
            return {"target": "", "username": parts[0], "password": parts[1]}
    parts = line.split()
    if len(parts) == 3 and parts[0] and parts[1] and parts[2]:  # host user pass
        return {"target": parts[0], "username": parts[1], "password": parts[2]}
    if "://" in line:
        return None  # 纯 URL，不是凭据
    for sep in (":", "/", ","):  # user:pass / user/pass / user,pass
        if sep in line:
            p = [x.strip() for x in line.split(sep)]
            if len(p) == 2 and p[0] and p[1]:
                if p[1].isdigit() and ("." in p[0] or p[0].lower() == "localhost"):
                    continue  # host:port，不是凭据
                return {"target": "", "username": p[0], "password": p[1]}
            if len(p) > 2 and p[0] and all(x for x in p[1:]):
                return {"target": "", "username": p[0], "password": sep.join(p[1:])}
    if len(parts) == 2 and parts[0] and parts[1]:  # user pass
        return {"target": "", "username": parts[0], "password": parts[1]}
    return None


def _parse_auth_line(line: str) -> Optional[dict[str, Any]]:
    """单行 → 一条 binding（raw 形式）。头格式/中文账密整行交给 normalize_binding 解析。"""
    if _AUTH_HEADER_RE.search(line) or _COOKIE_HEADER_RE.search(line) \
            or _BEARER_RE.search(line) or _USER_PASS_LINE.search(line):
        return {"raw": line}
    if _KV_COOKIE.match(line.split(";")[0].strip()):  # 裸 Cookie 串
        return {"raw": line}
    return _split_cred_line(line)


def _split_smart_blocks(text: str) -> list[str]:
    """Split mixed pasted text into blocks, keeping raw HTTP header+body together."""
    raw = (text or "").replace("\r\n", "\n").strip()
    if not raw:
        return []
    raw_blocks = [b.strip() for b in re.split(r"\n\s*\n+", raw) if b.strip()]
    merged: list[str] = []
    i = 0
    while i < len(raw_blocks):
        cur = raw_blocks[i]
        if (
            i + 1 < len(raw_blocks)
            and _HTTP_FULL_START.match(cur.splitlines()[0].strip())
            and not _HTTP_FULL_START.match(raw_blocks[i + 1].splitlines()[0].strip())
            and not _CURL_START_RE.match(raw_blocks[i + 1])
            and not _FETCH_START_RE.match(raw_blocks[i + 1])
        ):
            nxt = raw_blocks[i + 1].strip()
            if nxt.startswith("{") or ("=" in nxt and ":" not in nxt.split("=")[0]):
                merged.append(f"{cur}\n\n{nxt}")
                i += 2
                continue
        merged.append(cur)
        i += 1
    return merged


def parse_auth_batch(text: str) -> list[dict[str, Any]]:
    """智能多格式凭据解析：兼容批量行 + 原始 HTTP 请求 + cURL + fetch + 自然语言段落。"""
    out: list[dict[str, Any]] = []
    idx = 1
    for block in _split_smart_blocks(text):
        # 1. Chrome DevTools cURL block
        if _CURL_START_RE.match(block):
            rec = _parse_curl_block(block, idx)
            if rec:
                out.append(rec)
                idx += 1
                continue
        # 2. Chrome DevTools fetch(...) block
        if _FETCH_START_RE.match(block):
            rec = _parse_fetch_block(block, idx)
            if rec:
                out.append(rec)
                idx += 1
                continue
        # 3. Burp / Raw HTTP request block (only if it has real headers or body creds)
        if _HTTP_FULL_START.match(block.splitlines()[0].strip()):
            rec = _parse_http_request_block(block, idx)
            if rec:
                out.append(rec)
                idx += 1
                continue
        # 4. Legacy line-by-line + natural language fallback
        for raw_line in block.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(_COMMENT_PREFIXES):
                continue
            parsed = _parse_auth_line(line)
            if parsed:
                nb = normalize_binding(parsed)
                if nb["kinds"]:
                    out.append(_enrich_binding(nb, source_format="batch_line", hint_text=line, idx=idx))
                    idx += 1
                    continue
            # Check natural language multi-account segments (e.g. separated by ； or ;)
            if any(k in line.lower() for k in ("账号", "帐号", "密码", "cookie", "token", "bearer", "jwt", "管理员", "用户a", "用户b", "eyj")):
                for seg in re.split(r"[；;]+", line):
                    seg = seg.strip()
                    if not seg:
                        continue
                    rec = _parse_natural_language_segment(seg, idx)
                    if rec:
                        out.append(rec)
                        idx += 1
    return out


def preview_auth_batch(text: str, limit: int = 500) -> dict[str, Any]:
    """供创建/编辑任务与凭据保险库前端实时预览（全脱敏，不回显明文密码/Token）。"""
    lines = [ln.strip() for ln in (text or "").splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith(_COMMENT_PREFIXES)]
    bindings = parse_auth_batch(text)
    # Keep legacy ignored line accounting clean when no block-level parser matched
    has_block_format = any(b.get("source_format") in ("http_request", "curl", "fetch", "natural_language") for b in bindings)
    ignored = [] if has_block_format else [ln for ln in lines if _parse_auth_line(ln) is None]
    by_kind: dict[str, int] = {}
    for b in bindings:
        for k in b.get("kinds") or []:
            by_kind[k] = by_kind.get(k, 0) + 1
    return {
        "total_lines": len(lines),
        "parsed": len(bindings),
        "bindings": bindings[:limit],
        "ignored": ignored[:20],
        "ignored_total": len(ignored),
        "by_kind": by_kind,
    }


# ---- 匹配 ----

def _norm_url(u: str) -> str:
    u = _strip(u)
    if not u:
        return ""
    if "://" not in u:
        u = "http://" + u
    p = urlparse(u)
    path = p.path.rstrip("/") or ""
    netloc = (p.netloc or "").lower()
    return f"{p.scheme.lower()}://{netloc}{path}"


def _host_of(u: str) -> str:
    from app.urlnorm import ensure_scheme, safe_hostname
    u = _strip(u)
    if not u:
        return ""
    if "://" not in u and "/" not in u:
        # 裸 IPv6(2001:db8::1) 与带括号 IPv6([2001:db8::1]/[..]:8080) 都不能按 ':' 切
        # （会截断成第一段 '[2001'）；统一走 urlnorm ensure_scheme+safe_hostname 取主机名。
        return safe_hostname(ensure_scheme(u)) or u.lower()
    return safe_hostname(u)


def _hostport_of(u: str) -> str:
    from app.urlnorm import is_bare_ipv6, safe_port, safe_urlparse
    u = _strip(u)
    if not u:
        return ""
    if "://" not in u and "/" not in u:
        return u.lower()
    p = safe_urlparse(u)
    host = (p.hostname or "").lower()
    if not host:
        return ""
    disp = f"[{host}]" if is_bare_ipv6(host) else host
    port = safe_port(p)
    if port:
        return f"{disp}:{port}"
    return disp


@dataclass
class MatchResult:
    matched: bool
    matched_by: str = ""
    binding_target: str = ""
    context: dict[str, Any] = field(default_factory=dict)


def match_auth_to_target(
    url: str,
    bindings: list[dict[str, Any]] | Any,
    manual_lines: list[str] | None = None,
) -> MatchResult:
    """按优先级把 bindings 绑到某个目标 URL；可合并多条命中。"""
    norms = normalize_bindings(bindings)
    if not norms:
        return MatchResult(matched=False)

    url_n = _norm_url(url)
    host = _host_of(url)
    hostport = _hostport_of(url)
    lines = [_strip(x) for x in (manual_lines or []) if _strip(x)]

    buckets: dict[str, list[dict]] = {
        "url": [], "line": [], "hostport": [], "host": [], "star": [],
    }
    for b in norms:
        key = _strip(b.get("target")) or "*"
        if key == "*":
            buckets["star"].append(b)
            continue
        if _norm_url(key) and _norm_url(key) == url_n:
            buckets["url"].append(b)
            continue
        if key in lines or _norm_url(key) in {_norm_url(x) for x in lines}:
            # 清单行：仅当该行确实指向当前 url
            for line in lines:
                if key == line or _norm_url(key) == _norm_url(line):
                    if _host_of(line) == host or _norm_url(line) == url_n:
                        buckets["line"].append(b)
                        break
            continue
        if _hostport_of(key) and _hostport_of(key) == hostport:
            buckets["hostport"].append(b)
            continue
        if _host_of(key) and _host_of(key) == host:
            buckets["host"].append(b)

    chosen: list[dict] = []
    matched_by = ""
    binding_target = ""
    for label in ("url", "line", "hostport", "host", "star"):
        if buckets[label]:
            chosen = buckets[label]
            matched_by = label if label != "star" else "default"
            binding_target = chosen[0].get("target") or "*"
            break

    if not chosen:
        return MatchResult(matched=False)

    merged = _merge_contexts(chosen)
    return MatchResult(
        matched=True,
        matched_by=matched_by,
        binding_target=binding_target,
        context=merged,
    )


def _merge_contexts(items: list[dict]) -> dict[str, Any]:
    cookies: dict[str, str] = {}
    headers: dict[str, str] = {}
    kinds: list[str] = []
    username = password = login_url = ""
    totp_secret = totp_field = username_field = password_field = ""
    for it in items:
        cookies.update(it.get("cookies") or {})
        headers.update(it.get("headers") or {})
        if it.get("username") and it.get("password"):
            username, password = it["username"], it["password"]
        if it.get("login_url"):
            login_url = it["login_url"]
        if it.get("totp_secret"):
            totp_secret = it["totp_secret"]
        if it.get("totp_field"):
            totp_field = it["totp_field"]
        if it.get("username_field"):
            username_field = it["username_field"]
        if it.get("password_field"):
            password_field = it["password_field"]
        for k in it.get("kinds") or []:
            if k not in kinds:
                kinds.append(k)
    return {
        "username": username,
        "password": password,
        "cookies": cookies,
        "headers": headers,
        "login_url": login_url,
        "totp_secret": totp_secret,
        "totp_field": totp_field or "totp",
        "username_field": username_field or "username",
        "password_field": password_field or "password",
        "kinds": kinds,
        "cookie_names": sorted(cookies.keys()),
        "header_names": sorted(headers.keys()),
    }


def resolve_auth_context_for_target(
    task_bindings: Any,
    url: str,
    manual_lines: list[str] | None = None,
) -> Optional[dict[str, Any]]:
    """入队时调用：匹配成功才返回 auth_context；未匹配返回 None（不刷 unused 到无关 FOFA 目标）。"""
    if not has_any_bindings(task_bindings):
        return None
    m = match_auth_to_target(url, task_bindings, manual_lines)
    if not m.matched:
        return None
    ctx = dict(m.context)
    ctx["matched"] = True
    ctx["matched_by"] = m.matched_by
    ctx["binding_target"] = m.binding_target
    return ctx


# ---- 启动必试 ----

@dataclass
class AuthAttemptResult:
    used: bool
    matched: bool
    status: str  # injected | login_ok | login_fail | unused
    kinds: list[str] = field(default_factory=list)
    matched_by: str = ""
    binding_target: str = ""
    reason: str = ""
    cookie_names: list[str] = field(default_factory=list)
    header_names: list[str] = field(default_factory=list)

    def as_event(self) -> dict[str, Any]:
        return {
            "used": self.used,
            "matched": self.matched,
            "status": self.status,
            "kinds": list(self.kinds),
            "matched_by": self.matched_by,
            "binding_target": self.binding_target,
            "reason": self.reason[:300],
            "cookie_names": list(self.cookie_names),
            "header_names": list(self.header_names),
        }

    def as_status(self) -> dict[str, Any]:
        return self.as_event()


_LOGIN_PATHS = ("/login", "/user/login", "/admin/login", "/account/login", "/signin")


def bootstrap_auth(executor: Any, auth_context: dict | None, base_url: str) -> AuthAttemptResult:
    """Worker 启动时调用：有 cookie/bearer 则注入；有账密则尝试登录。"""
    ctx = dict(auth_context or {})
    kinds = list(ctx.get("kinds") or [])
    matched = bool(ctx.get("matched", True))  # 旧数据缺省当已匹配
    matched_by = _strip(ctx.get("matched_by"))
    binding_target = _strip(ctx.get("binding_target"))

    if ctx.get("matched") is False or (not kinds and not ctx.get("cookies") and not ctx.get("headers")
                                       and not (ctx.get("username") and ctx.get("password"))):
        return AuthAttemptResult(
            used=False, matched=False, status="unused",
            reason="凭据区未匹配到本目标，未使用",
            matched_by=matched_by, binding_target=binding_target,
        )

    cookies = dict(ctx.get("cookies") or {})
    headers = dict(ctx.get("headers") or {})
    username = _strip(ctx.get("username"))
    password = _strip(ctx.get("password"))
    login_url = _strip(ctx.get("login_url"))
    totp_secret = _strip(ctx.get("totp_secret"))
    totp_field = _strip(ctx.get("totp_field")) or "totp"

    if not kinds:
        if cookies:
            kinds.append("cookie")
        if headers.get("Authorization"):
            kinds.append("bearer")
        if username and password:
            kinds.append("password")

    if not kinds:
        return AuthAttemptResult(
            used=False, matched=matched, status="unused",
            reason="凭据为空", matched_by=matched_by, binding_target=binding_target,
        )

    # 1) Cookie / Bearer 注入
    if cookies or headers:
        r = executor.session_set(cookies=cookies or None, headers=headers or None)
        if not r.get("ok"):
            return AuthAttemptResult(
                used=True, matched=True, status="login_fail", kinds=kinds,
                matched_by=matched_by, binding_target=binding_target,
                reason=f"session_set 失败: {r.get('error', '')}"[:300],
                cookie_names=sorted(cookies.keys()),
                header_names=sorted(headers.keys()),
            )

    # 2) 仅会话注入、无账密
    if not (username and password):
        return AuthAttemptResult(
            used=True, matched=True, status="injected", kinds=kinds,
            matched_by=matched_by, binding_target=binding_target,
            reason="已注入用户提供的 Cookie/Authorization，后续请求自动携带",
            cookie_names=sorted(cookies.keys()) or list(getattr(executor, "_session_cookies", {}).keys())[:20],
            header_names=sorted(headers.keys()) or list(getattr(executor, "_session_headers", {}).keys())[:20],
        )

    # 3) 账密登录
    login_res = try_user_login(executor, base_url, username, password, login_url, totp_secret=totp_secret, totp_field=totp_field)
    status = "login_ok" if login_res.get("ok") else "login_fail"
    return AuthAttemptResult(
        used=True, matched=True, status=status, kinds=kinds,
        matched_by=matched_by, binding_target=binding_target,
        reason=_strip(login_res.get("reason") or login_res.get("error") or "")[:300],
        cookie_names=sorted(getattr(executor, "_session_cookies", {}).keys())[:30],
        header_names=sorted(getattr(executor, "_session_headers", {}).keys())[:20],
    )


def try_user_login(
    executor: Any,
    base_url: str,
    username: str,
    password: str,
    login_url: str = "",
    totp_secret: str = "",
    totp_field: str = "totp",
) -> dict[str, Any]:
    """Best-effort 表单登录（自动处理隐藏字段与 TOTP 2FA）；成功则会话 jar 已吸收 Set-Cookie。"""
    base = _strip(base_url)
    if not base:
        return {"ok": False, "reason": "无目标 URL"}
    from app.urlnorm import ensure_scheme, safe_urlparse
    base = ensure_scheme(base)  # 裸合法 IPv6 补方括号(http://[2001:db8::1])，避免登录候选 URL 非法
    _p = safe_urlparse(base)
    origin = f"{_p.scheme or 'http'}://{_p.netloc}" if _p.netloc else base

    def _totp_now() -> str:
        if not _strip(totp_secret):
            return ""
        try:
            from app.vault import generate_totp

            return generate_totp(_strip(totp_secret))
        except Exception:
            return ""

    _otp_keys = ("otp", "totp", "mfa", "2fa", "google", "authenticator", "verifycode", "verify_code")

    def _find_otp_field(fields: dict[str, str]) -> str:
        tf = _strip(totp_field).lower()
        for k in fields:
            if k.lower() == tf:
                return k
        for k in fields:
            kl = k.lower()
            if any(tok in kl for tok in _otp_keys):
                return k
        return ""

    candidates: list[str] = []
    if login_url:
        candidates.append(login_url if "://" in login_url else urljoin(origin + "/", login_url.lstrip("/")))
    candidates.append(base)
    for p in _LOGIN_PATHS:
        candidates.append(urljoin(origin + "/", p.lstrip("/")))

    seen = set()
    last_reason = "未找到可用登录表单"
    for page_url in candidates:
        if page_url in seen:
            continue
        seen.add(page_url)
        get_r = executor.http_request(page_url, method="GET", follow_redirects=True, timeout=15)
        if not get_r.get("ok"):
            last_reason = f"打开登录页失败: {get_r.get('error') or get_r.get('status_code')}"
            continue
        body = get_r.get("body") or get_r.get("response_body") or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8", "ignore")
        form = _extract_login_form(body, page_url)
        if not form:
            # JSON 风格：直接 POST 常见字段（含 TOTP）
            for api_path in ("/api/login", "/api/user/login", "/api/auth/login", "/login"):
                api_url = urljoin(origin + "/", api_path.lstrip("/"))
                if api_url in seen:
                    continue
                seen.add(api_url)
                payload: dict[str, Any] = {
                    "username": username, "password": password,
                    "userName": username, "account": username,
                }
                code = _totp_now()
                if code:
                    payload.update({"totp": code, "otp": code, "totp_code": code, "mfa_code": code})
                post = executor.http_request(
                    api_url, method="POST", json_body=payload, follow_redirects=True, timeout=15,
                )
                verdict = _judge_login_success(executor, post, origin)
                if verdict.get("ok"):
                    return verdict
                last_reason = verdict.get("reason") or last_reason
            last_reason = f"页面无登录表单: {page_url}"
            continue

        post_url = form["action"]
        data = dict(form["fields"])
        # 填用户名字段
        user_keys = [k for k in data if re.search(r"(?i)user|account|login|email|name", k)]
        pass_keys = [k for k in data if re.search(r"(?i)pass|pwd", k)]
        if not user_keys:
            user_keys = ["username"]
            data.setdefault("username", "")
        if not pass_keys:
            pass_keys = ["password"]
            data.setdefault("password", "")
        data[user_keys[0]] = username
        data[pass_keys[0]] = password

        code = _totp_now()
        otp_filled_key = ""
        if code:
            otp_filled_key = _find_otp_field(data)
            if otp_filled_key:
                data[otp_filled_key] = code

        def _submit_form(fields: dict[str, str]) -> dict:
            body_enc = "&".join(f"{_q(k)}={_q(v)}" for k, v in fields.items())
            post = executor.http_request(
                post_url, method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                data=body_enc,
                follow_redirects=True, timeout=20,
            )
            return _judge_login_success(executor, post, origin, form_url=page_url)

        verdict = _submit_form(data)
        if verdict.get("ok"):
            return verdict
        last_reason = verdict.get("reason") or last_reason

        # 第一步登录后进入二次验证页面：OTP 单字段提交（同 URL）再试一次
        reason_l = str(verdict.get("reason") or "").lower()
        if _strip(totp_secret) and not otp_filled_key and any(
            tok in reason_l for tok in ("otp", "totp", "验证码", "二次", "两步", "mfa", "2fa", "verify")
        ):
            code2 = _totp_now()
            if code2:
                fields2 = dict(data)
                fields2[_strip(totp_field) or "totp"] = code2
                fields2["otp"] = code2
                verdict2 = _submit_form(fields2)
                if verdict2.get("ok"):
                    return verdict2
                last_reason = verdict2.get("reason") or last_reason

    return {"ok": False, "reason": last_reason}


def _q(s: str) -> str:
    from urllib.parse import quote_plus
    return quote_plus(str(s), safe="")


def _extract_login_form(html: str, page_url: str) -> Optional[dict[str, Any]]:
    if not html:
        return None
    # 找带 password 的 form
    forms = re.findall(r"(?is)<form\b[^>]*>.*?</form>", html)
    for form_html in forms:
        if not re.search(r'(?i)type=["\']?password', form_html):
            continue
        action_m = re.search(r'(?is)<form\b[^>]*\baction=["\']([^"\']*)["\']', form_html)
        action = (action_m.group(1) if action_m else "") or page_url
        action = urljoin(page_url, action)
        fields: dict[str, str] = {}
        for inp in re.finditer(r"(?is)<input\b[^>]*>", form_html):
            tag = inp.group(0)
            name_m = re.search(r'\bname=["\']([^"\']+)["\']', tag, re.I)
            if not name_m:
                continue
            name = name_m.group(1)
            val_m = re.search(r'\bvalue=["\']([^"\']*)["\']', tag, re.I)
            fields[name] = val_m.group(1) if val_m else ""
        return {"action": action, "fields": fields}
    return None


def _verify_session_alive(executor: Any, origin: str) -> bool | None:
    """登录态复验：带当前会话 GET 站点首页。

    未登录时站点通常 302 回登录页或渲染含密码框的登录表单——这能消除
    「失败登录也下发 session cookie」造成的假阳性。返回 True=已登录 /
    False=未登录 / None=站点结构特殊无法判断（此时退回基于会话 Cookie 的弱判定）。
    """
    try:
        r = executor.http_request(
            origin.rstrip("/") + "/", method="GET", follow_redirects=True, timeout=10,
        )
        if not r.get("ok"):
            return None
        final = str(r.get("final_url") or r.get("url") or "").lower()
        body = r.get("body") or r.get("response_body") or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8", "ignore")
        if "login" in final and "logout" not in final:
            return False
        if re.search(r"<input[^>]+type=[\"']?password", body or "", re.I):
            return False
        return True
    except Exception:
        return None


def _judge_login_success(
    executor: Any,
    post_result: dict,
    origin: str,
    form_url: str = "",
    pre_cookies: frozenset | set | None = None,
) -> dict[str, Any]:
    """登录成功判定（POST 前传 pre_cookies=当时的 cookie 键集合做差分）。

    此前 `(status in (200,302) and cookies)` 的兜底把「失败登录也刷新 session
    cookie」判成成功——credential_brute 对任何发 Cookie 的站点第一次尝试即
    误报弱口令。现在的证据链：失败特征文案 → 会话 Cookie **键差分** → 疑似
    成功后强制首页复验（未登录站点会 302 回 login 或渲染密码框）。
    """
    if not post_result.get("ok"):
        return {"ok": False, "reason": f"登录请求失败: {post_result.get('error') or post_result.get('status_code')}"}
    status = int(post_result.get("status_code") or 0)
    body = post_result.get("body") or post_result.get("response_body") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "ignore")
    final_url = _strip(post_result.get("final_url") or post_result.get("url") or "")
    body_l = body.lower()

    if re.search(r"(验证码|captcha|太多次|锁定|locked|too many)", body_l):
        return {"ok": False, "reason": "登录失败：可能需要验证码或账号被锁定"}
    if status in (401, 403):
        return {"ok": False, "reason": f"登录失败：HTTP {status}"}
    # 失败特征文案扩充：覆盖更多中文系统的失败措辞
    if re.search(r"(密码错误|密码不正确|用户名或密码|账号或密码|登录失败|login fail|"
                 r"invalid (?:user(?:name)?|password|credentials)|认证失败|用户不存在|账号不存在)", body_l):
        return {"ok": False, "reason": "登录失败：用户名或密码错误"}

    cookies = getattr(executor, "_session_cookies", {}) or {}
    pre = set(pre_cookies or ())
    new_cookies = {k for k in cookies if k not in pre}
    sessionish_new = any(re.search(r"(?i)session|token|castgc|jwt|auth|sid", k) for k in new_cookies)
    left_login = bool(final_url) and ("login" not in final_url.lower()) and (
        not form_url or final_url.rstrip("/") != form_url.rstrip("/"))
    # 明确成功码（code:0 在大量框架里是失败，不算成功）
    json_ok = bool(re.search(r'"(?:code|status|errcode)"\s*:\s*"?200"?(?![0-9])|'
                             r'"success"\s*:\s*true|"ok"\s*:\s*true', body_l))

    suspected_reason = ""
    if sessionish_new:
        suspected_reason = f"POST 后新增会话 Cookie（{sorted(new_cookies)[:3]}）"
    elif left_login:
        suspected_reason = f"跳转离开登录页（final={final_url[:60] or origin}）"
    elif json_ok:
        suspected_reason = "响应 JSON 明确成功码"
    if not suspected_reason:
        return {"ok": False, "reason": "登录后未观察到新会话 Cookie/跳转/成功码，判定失败"}

    # 疑似成功 → 复验确认：消除「失败登录也下发 session cookie」的假阳性
    verified = _verify_session_alive(executor, origin)
    if verified is False:
        return {"ok": False,
                "reason": f"疑似登录但复验未通过（首页仍要求登录；{suspected_reason}）"}
    suffix = "复验通过" if verified else "复验不可判，基于会话 Cookie 判定"
    return {
        "ok": True,
        "reason": f"登录成功（{suffix}；{suspected_reason}，final={final_url[:60] or origin}）",
    }


def format_auth_status_message(result: AuthAttemptResult | dict) -> str:
    d = result.as_event() if isinstance(result, AuthAttemptResult) else dict(result)
    kinds = ",".join(d.get("kinds") or []) or "-"
    status = d.get("status") or "?"
    bind = d.get("binding_target") or "-"
    reason = d.get("reason") or ""
    if status == "unused":
        return f"凭据未使用：{reason or '未匹配本目标'}"
    if status == "injected":
        names = ",".join(d.get("cookie_names") or d.get("header_names") or []) or kinds
        return f"凭据[{kinds}] → 绑定 {bind} → 已注入 {names}"
    if status == "login_ok":
        return f"凭据[{kinds}] → 绑定 {bind} → 登录成功：{reason}"
    if status == "login_fail":
        return f"凭据[{kinds}] → 绑定 {bind} → 登录失败：{reason}"
    return f"凭据[{kinds}] → {status}：{reason}"


def user_auth_prompt_block(auth_context: dict | None, attempt: dict | None = None) -> str:
    """注入 worker 的用户凭据说明 + 系统尝试结果。"""
    ctx = dict(auth_context or {})
    if not ctx and not attempt:
        return ""
    lines = ["# 用户提供的登录凭据（入场券，登录成功本身不是洞）"]
    kinds = ctx.get("kinds") or []
    if kinds:
        lines.append(f"- 类型：{', '.join(kinds)}")
    if ctx.get("binding_target"):
        lines.append(f"- 绑定：{ctx.get('binding_target')}（匹配方式 {ctx.get('matched_by') or '-'}）")
    if ctx.get("cookie_names"):
        lines.append(f"- Cookie 名：{', '.join(ctx['cookie_names'])}")
    if ctx.get("header_names"):
        lines.append(f"- Header 名：{', '.join(ctx['header_names'])}")
    if ctx.get("username"):
        lines.append(f"- 账号：{ctx['username']} （密码已由系统持有，勿回显）")
    if ctx.get("login_url"):
        lines.append(f"- 登录 URL：{ctx['login_url']}")

    if attempt:
        st = attempt.get("status")
        lines.append(f"- 系统启动尝试：{attempt.get('status')} — {attempt.get('reason') or ''}")
        if st in ("injected", "login_ok"):
            lines.append("纪律：会话已就绪，直接带登录态深挖；禁止重复无效登录；只登录成功不算洞。")
        elif st == "login_fail":
            lines.append("纪律：系统登录未成功，可换登录入口/记录失败后继续测未授权面；勿反复空撞同一接口。")
        elif st == "unused":
            lines.append("纪律：本目标未匹配到凭据，按无登录态挖掘。")
    else:
        lines.append("纪律：必须先使用上述凭据登录或 session_set；登录成功后深挖越权/敏感数据/写操作。")
    return "\n".join(lines) + "\n\n"
