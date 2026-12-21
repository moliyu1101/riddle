"""Modern Protocol Deep Auditor: GraphQL, WebSocket Origin (CSWSH), and gRPC reflection."""
from __future__ import annotations

import base64
import os
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import httpx


def audit_graphql_endpoint(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    sample_query: str = "",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Audit GraphQL endpoint for anonymous introspection, batching, and sensitive field exposure."""
    hdrs = {"Content-Type": "application/json", **dict(headers or {})}
    findings: list[dict[str, Any]] = []
    introspection_enabled = False
    batching_enabled = False
    types_sample: list[str] = []

    with httpx.Client(timeout=timeout, follow_redirects=False, verify=False) as client:
        try:
            r1 = client.post(url, headers=hdrs, json={"query": "{ __schema { types { name } } }"})
            if r1.status_code == 200 and "__schema" in (r1.text or ""):
                introspection_enabled = True
                try:
                    t_list = (((r1.json().get("data") or {}).get("__schema") or {}).get("types")) or []
                    types_sample = [str(t.get("name")) for t in t_list if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")][:20]
                except Exception:
                    pass
                findings.append({"kind": "graphql_introspection_enabled", "severity": "medium", "detail": "Anonymous GraphQL introspection returned schema types."})
        except Exception as exc:
            return {"ok": False, "url": url, "error": str(exc), "findings": []}

        try:
            r2 = client.post(url, headers=hdrs, json=[{"query": "{ __typename }"}, {"query": "{ __typename }"}])
            if r2.status_code == 200 and isinstance(r2.json(), list) and len(r2.json()) == 2:
                batching_enabled = True
                findings.append({"kind": "graphql_batching_enabled", "severity": "low", "detail": "Array query batching accepted (review rate-limit controls)."})
        except Exception:
            pass

        sample_resp_preview = ""
        if sample_query:
            try:
                r3 = client.post(url, headers=hdrs, json={"query": sample_query})
                sample_resp_preview = (r3.text or "")[:800]
                low = sample_resp_preview.lower()
                if r3.status_code == 200 and '"data"' in low and any(k in low for k in ("phone", "email", "password", "secret", "ssn", "token")):
                    findings.append({"kind": "graphql_sensitive_field_exposure", "severity": "high", "detail": "Query returned sensitive fields without authorization error."})
            except Exception:
                pass

    return {
        "ok": True,
        "url": url,
        "introspection_enabled": introspection_enabled,
        "batching_enabled": batching_enabled,
        "types_sample": types_sample,
        "sample_response_preview": sample_resp_preview,
        "findings": findings,
    }


def audit_websocket_origin(
    ws_url: str,
    *,
    evil_origin: str = "https://evil-attacker.example",
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Perform a minimal RFC 6455 handshake checking whether arbitrary cross-origin Origin is accepted."""
    parsed = urlparse(ws_url)
    use_tls = parsed.scheme.lower() == "wss"
    host = parsed.hostname or ""
    port = parsed.port or (443 if use_tls else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    if not host:
        return {"ok": False, "error": "Invalid WebSocket URL"}
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"Origin: {evil_origin}\r\n\r\n"
    ).encode("ascii")
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        sock: socket.socket = raw
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw, server_hostname=host)
        try:
            sock.sendall(req)
            resp = sock.recv(1024).decode("latin-1", errors="replace")
        finally:
            sock.close()
        first_line = resp.splitlines()[0] if resp else ""
        accepted = "101" in first_line
        return {
            "ok": True,
            "ws_url": ws_url,
            "origin_tested": evil_origin,
            "status_line": first_line,
            "cswsh_risk": accepted,
        }
    except Exception as exc:
        return {"ok": False, "ws_url": ws_url, "error": str(exc), "cswsh_risk": False}


def audit_grpc_reflection(host: str, port: int = 50051, *, timeout: float = 4.0) -> dict[str, Any]:
    """Probe TCP/HTTP2 gRPC port reachability and note optional grpcio reflection check."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            banner = sock.recv(64)
        is_h2 = bool(banner)
        return {
            "ok": True,
            "host": host,
            "port": int(port),
            "http2_preface_ack": is_h2,
            "banner_hex": banner[:16].hex(),
        }
    except Exception as exc:
        return {"ok": False, "host": host, "port": int(port), "error": str(exc), "http2_preface_ack": False}


def audit_oauth_oidc_flow(authorize_url: str, *, evil_redirect: str = "https://evil-attacker.example/cb") -> dict[str, Any]:
    """Analyze an OAuth/OIDC authorization URL for missing CSRF `state`, PKCE, and open `redirect_uri`."""
    from urllib.parse import parse_qs, urlencode, urlunparse

    parsed = urlparse(authorize_url or "")
    qs = parse_qs(parsed.query or "")
    issues: list[dict[str, Any]] = []
    if "state" not in qs or not (qs["state"][0] or "").strip():
        issues.append({"kind": "oauth_missing_state", "severity": "medium", "detail": "授权 URL 缺少 CSRF state 参数"})
    if qs.get("response_type", [""])[0] == "code" and "code_challenge" not in qs:
        issues.append({"kind": "oauth_missing_pkce", "severity": "low", "detail": "Authorization Code 流程未启用 PKCE (code_challenge)"})
    if "redirect_uri" in qs:
        test_qs = dict(qs)
        test_qs["redirect_uri"] = [evil_redirect]
        tampered_url = urlunparse(parsed._replace(query=urlencode(test_qs, doseq=True)))
    else:
        tampered_url = ""
    return {
        "ok": True,
        "authorize_url": authorize_url,
        "issues": issues,
        "has_state": "state" in qs,
        "has_pkce": "code_challenge" in qs,
        "tampered_redirect_probe_url": tampered_url,
    }
