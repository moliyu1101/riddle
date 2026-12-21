"""Multi-role session state helpers extracted from ToolExecutor."""
from __future__ import annotations

import json
import re
from typing import Any

_REJECTION_PATTERNS = (
    "密码错误", "用户名或密码", "账号不存在", "invalid credential", "invalid password",
    "unauthorized", "login failed", "认证失败", "令牌无效", "token expired",
)


class SessionState:
    """Isolated cookie/header container with explicit-credential tracking."""

    def __init__(self, *, max_cookies: int = 50, max_headers: int = 30) -> None:
        self.cookies: dict[str, str] = {}
        self.headers: dict[str, str] = {}
        self.explicit_keys: set[str] = set()
        self.max_cookies = max_cookies
        self.max_headers = max_headers

    def set_explicit_cookie(self, name: str, value: str) -> None:
        if name and len(self.cookies) < self.max_cookies or name in self.cookies:
            self.cookies[name] = str(value)[:4096]
            self.explicit_keys.add(f"c:{name}")

    def set_explicit_header(self, name: str, value: str) -> None:
        if name and len(self.headers) < self.max_headers or name in self.headers:
            self.headers[name] = str(value)[:4096]
            self.explicit_keys.add(f"h:{name}")

    def snapshot(self) -> dict[str, dict[str, str]]:
        return {"cookies": dict(self.cookies), "headers": dict(self.headers)}

    def restore(self, snap: dict[str, dict[str, str]]) -> None:
        self.cookies = dict(snap.get("cookies") or {})
        self.headers = dict(snap.get("headers") or {})


def extract_json_auth_token(body: str) -> str:
    """Extract bearer/session token from common JSON login responses."""
    raw = (body or "").strip()
    if not raw.startswith("{"):
        return ""
    try:
        data = json.loads(raw)
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    candidates: list[Any] = [data]
    for nested_key in ("data", "result", "payload"):
        if isinstance(data.get(nested_key), dict):
            candidates.append(data[nested_key])
    for obj in candidates:
        for k in ("token", "access_token", "accessToken", "jwt", "auth_token", "sessionToken"):
            v = obj.get(k)
            if isinstance(v, str) and len(v.strip()) >= 8:
                return v.strip()
    return ""


def looks_like_login_rejection(status_code: int, body: str) -> bool:
    if status_code in (401, 403):
        return True
    low = (body or "").lower()
    if not low:
        return False
    if re.search(r'"(?:code|status)"\s*:\s*(?:401|403|40001|-1)\b', low):
        return True
    return any(p in low for p in _REJECTION_PATTERNS)
