"""云/K8s 与 Windows AD 只读专用审计器（对应工具 audit_k8s_cluster / audit_ad_domain）。

安全红线：只发送 GET / 协议只读握手（LDAP 匿名 BindRequest、TCP 建连探测），
不创建/修改任何资源，不读取或回显 Secret 内容。
"""
from __future__ import annotations

import socket
from typing import Any

import httpx

_AD_PORTS = (88, 135, 139, 389, 445, 464, 636, 3268, 3269, 5985, 5986, 3389)
_ANON_BIND = bytes.fromhex("300c020101600702010304008000")


def audit_k8s_cluster(api_url: str, *, token: str = "", timeout: float = 6.0) -> dict[str, Any]:
    """对 Kubernetes API 执行只读匿名/令牌可达性审计：/version 与 /api/v1/namespaces。"""
    url = str(api_url or "").strip().rstrip("/")
    if not (url.startswith("http://") or url.startswith("https://")):
        return {"ok": False, "error": "api_url 必须以 http:// 或 https:// 开头"}
    headers = {"User-Agent": "riddle-k8s-audit/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    out: dict[str, Any] = {"ok": True, "api_url": url, "anonymous_readable": False, "namespaces": [], "checked": []}
    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=False, trust_env=False) as client:
            r_ver = client.get(f"{url}/version", headers=headers)
            out["version_status"] = r_ver.status_code
            if r_ver.status_code == 200:
                try:
                    vj = r_ver.json()
                    out["version"] = {k: vj.get(k) for k in ("gitVersion", "major", "minor", "platform") if k in vj}
                except Exception:
                    out["version"] = {}
            out["checked"].append({"path": "/version", "status_code": r_ver.status_code})

            r_ns = client.get(f"{url}/api/v1/namespaces", headers=headers)
            out["namespaces_status"] = r_ns.status_code
            out["checked"].append({"path": "/api/v1/namespaces", "status_code": r_ns.status_code})
            if r_ns.status_code == 200:
                try:
                    items = (r_ns.json() or {}).get("items") or []
                    names = [str((it.get("metadata") or {}).get("name") or "") for it in items if isinstance(it, dict)]
                    names = [n for n in names if n]
                    out["namespaces"] = names[:50]
                    out["anonymous_readable"] = True
                except Exception:
                    pass
            elif r_ns.status_code in (401, 403):
                out["auth_enforced"] = True
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "api_url": url, "error": f"K8s API 请求失败: {exc}"}
    return out


def _tcp_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def audit_ad_domain(host: str, *, timeout: float = 1.5) -> dict[str, Any]:
    """只读探测 Windows AD 域控常见端口与 LDAP 匿名绑定可达性。"""
    h = str(host or "").strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split(":", 1)[0].strip()
    if not h:
        return {"ok": False, "error": "host 不能为空"}
    open_ports = [p for p in _AD_PORTS if _tcp_open(h, p, timeout=timeout)]
    out: dict[str, Any] = {
        "ok": True,
        "host": h,
        "open_ports": open_ports,
        "ldap_anonymous_bind": False,
        "is_likely_dc": all(p in open_ports for p in (88, 389, 445)),
    }
    if 389 in open_ports:
        try:
            with socket.create_connection((h, 389), timeout=max(1.0, timeout)) as sock:
                sock.settimeout(max(1.0, timeout))
                sock.sendall(_ANON_BIND)
                raw = sock.recv(1024)
            ok = b"\x61" in raw and b"\x0a\x01\x00" in raw
            out["ldap_anonymous_bind"] = ok
            out["ldap_response_hex"] = raw[:40].hex()
        except Exception as exc:  # noqa: BLE001
            out["ldap_error"] = str(exc)[:160]
    return out
