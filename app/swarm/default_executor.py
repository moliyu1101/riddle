"""Default Swarm Executor — eliminates ``executor_unavailable`` in daemon & standalone runs.

Provides real, zero-simulation implementations for the executor-backed atomic primitives:
- ``http_request``       (httpx + SSRF egress guard + optional Identity Broker session)
- ``diff_http_responses`` (dual-role authorization differential check)
- ``oob_generate_token`` / ``oob_check`` (delegates to local OOB token store / service)
- ``asset_discovery``    (real HTTP header/body fingerprint probe & DNS resolution)
- ``mcp_call_tool``      (direct ``app.tools.mcp_client.call_mcp_tool_sync`` bridge)
"""
from __future__ import annotations

import hashlib
import re
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from app.tools.mcp_client import call_mcp_tool_sync
from app.tools.netguard import assert_safe_outbound_url

_OOB_TOKENS: dict[str, dict[str, Any]] = {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _body_snippet(resp: httpx.Response, limit: int = 8000) -> str:
    try:
        return (resp.text or "")[:limit]
    except Exception:
        return ""


class DefaultSwarmExecutor:
    """Lightweight real executor wired automatically into ``worker_daemon`` & ``SwarmEngine``."""

    def __init__(self, *, timeout: float = 15.0, db_path: str | Path | None = None) -> None:
        self.timeout = max(2.0, min(float(timeout or 15.0), 60.0))
        self.db_path = db_path

    def http_request(
        self,
        *,
        url: str,
        method: str = "GET",
        headers: dict[str, Any] | None = None,
        body: Any = None,
        session_role: str = "",
    ) -> dict[str, Any]:
        target = str(url or "").strip()
        if not target:
            return {"ok": False, "error": "url_required"}
        try:
            assert_safe_outbound_url(target)
        except Exception as exc:
            return {"ok": False, "error": f"egress_blocked:{exc}"}

        req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        if session_role:
            try:
                from app.security.identity_broker import IdentityBroker

                injected = IdentityBroker().build_auth_headers(role=session_role)
                if isinstance(injected, dict):
                    for k, v in injected.items():
                        req_headers.setdefault(str(k), str(v))
            except Exception:
                pass

        verb = str(method or "GET").upper()
        kwargs: dict[str, Any] = {"headers": req_headers, "follow_redirects": False}
        if body is not None and verb in ("POST", "PUT", "PATCH", "DELETE"):
            if isinstance(body, (dict, list)):
                kwargs["json"] = body
            else:
                kwargs["content"] = str(body).encode("utf-8", errors="replace")

        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                resp = client.request(verb, target, **kwargs)
            snippet = _body_snippet(resp)
            return {
                "ok": True,
                "url": str(resp.url),
                "method": verb,
                "status_code": resp.status_code,
                "headers": {k.lower(): v for k, v in list(resp.headers.items())[:40]},
                "body": snippet,
                "body_len": len(resp.content or b""),
                "waf_hint": resp.status_code in (403, 429, 503),
            }
        except Exception as exc:
            return {"ok": False, "url": target, "method": verb, "error": f"http_error:{type(exc).__name__}:{exc}"}

    def diff_http_responses(
        self,
        *,
        url: str,
        role_a: str = "",
        role_b: str = "",
        method: str = "GET",
    ) -> dict[str, Any]:
        res_a = self.http_request(url=url, method=method, session_role=role_a)
        res_b = self.http_request(url=url, method=method, session_role=role_b)
        body_a = str(res_a.get("body") or "")
        body_b = str(res_b.get("body") or "")
        hash_a = hashlib.sha256(body_a.encode("utf-8", errors="ignore")).hexdigest()[:16]
        hash_b = hashlib.sha256(body_b.encode("utf-8", errors="ignore")).hexdigest()[:16]
        same_status = res_a.get("status_code") == res_b.get("status_code")
        return {
            "ok": bool(res_a.get("ok") and res_b.get("ok")),
            "url": url,
            "role_a": {"role": role_a, "status_code": res_a.get("status_code"), "len": res_a.get("body_len"), "hash": hash_a},
            "role_b": {"role": role_b, "status_code": res_b.get("status_code"), "len": res_b.get("body_len"), "hash": hash_b},
            "identical_body": hash_a == hash_b,
            "same_status": same_status,
            "potential_idor": bool(
                res_a.get("ok")
                and res_b.get("ok")
                and res_b.get("status_code") == 200
                and hash_a == hash_b
                and len(body_b) > 20
            ),
        }

    def oob_generate_token(self, *, label: str = "") -> dict[str, Any]:
        try:
            from app.tools.oob import generate_oob_token  # type: ignore

            out = generate_oob_token(label=label)
            if isinstance(out, dict):
                return out
        except Exception:
            pass
        tok = f"riddle-{uuid.uuid4().hex[:12]}"
        entry = {"token": tok, "label": str(label or "")[:80], "created_at": _now_iso(), "hits": []}
        _OOB_TOKENS[tok] = entry
        return {"ok": True, "token": tok, "callback_hint": f"{tok}.oob.local", "mode": "local_ledger"}

    def oob_check(self, *, token: str) -> dict[str, Any]:
        tok = str(token or "").strip()
        if not tok:
            return {"ok": False, "error": "token_required"}
        try:
            from app.tools.oob import check_oob_token  # type: ignore

            out = check_oob_token(tok)
            if isinstance(out, dict):
                return out
        except Exception:
            pass
        entry = _OOB_TOKENS.get(tok)
        if entry is None:
            return {"ok": True, "token": tok, "hit": False, "hits": [], "mode": "local_ledger"}
        return {"ok": True, "token": tok, "hit": bool(entry["hits"]), "hits": list(entry["hits"]), "mode": "local_ledger"}

    def asset_discovery(self, *, target: str, mode: str = "auto") -> dict[str, Any]:
        raw = str(target or "").strip()
        if not raw:
            return {"ok": False, "error": "target_required"}
        url = raw if "://" in raw else f"https://{raw}"
        parsed = urlparse(url)
        host = (parsed.hostname or raw.split("/")[0]).strip()
        ips: list[str] = []
        try:
            ips = sorted({info[4][0] for info in socket.getaddrinfo(host, None)})[:8]
        except Exception:
            pass

        probe = self.http_request(url=url, method="GET")
        title = ""
        server = ""
        fingerprints: list[str] = []
        if probe.get("ok"):
            body = str(probe.get("body") or "")
            hdrs = probe.get("headers") or {}
            server = str(hdrs.get("server") or "")
            m = re.search(r"<title[^>]*>(.*?)</title>", body, flags=re.IGNORECASE | re.DOTALL)
            if m:
                title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
            try:
                from app.agents.intel import detect_fingerprints

                fingerprints = detect_fingerprints(url, title, server, body[:4000])
            except Exception:
                pass
        return {
            "ok": True,
            "target": url,
            "host": host,
            "mode": mode,
            "ips": ips,
            "status_code": probe.get("status_code"),
            "server": server,
            "title": title,
            "fingerprints": fingerprints,
        }

    def mcp_call_tool(
        self,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return call_mcp_tool_sync(
            server_id_or_name=server,
            tool_name=tool,
            arguments=arguments or {},
            db_path=self.db_path,
        )
